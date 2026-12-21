# Instance-wide source rate limiting

The proxy can limit what one client source does across every service on the
instance. It is meant to stop scanners that sweep hostnames, probe for services,
or flood connections. Per-service credential guessing is limited separately; see
[`../auth/README.md`](../auth/README.md).

A source is a client address, with IPv6 addresses grouped by /64. Once 256 /64s
of one IPv6 /48 are tracked, further /64s in that /48 share one source, so a
single allocation cannot fill the table or multiply its budgets.

## Checks

- **Connections.** Before the TLS handshake, each source has a token bucket for new
  connections and a cap on concurrent ones. Refused connections are closed. This
  applies to the main listener and to custom-port TCP listeners.
- **Requests.** Each source has a token bucket for HTTP requests across all
  services. Refused requests get `429` with `Retry-After`, `Cache-Control:
  no-store` and `Connection: close`.
- **Distinct hostnames.** A source may request a limited number of different
  hostnames per window. Further hostnames are refused and count as misses.
- **Misses.** These requests count against the source:
  - unknown hostnames
  - requests refused by IP, country or CrowdSec restrictions
  - unsafe paths
  - rejected PIN, password or header credentials
  - credential checks refused because the source is blocked or has used up its
    failure budget in the per-service limiter (a drained service budget does not
    count, since other sources can drain it)

  Reaching the miss limit within the window blocks the source from every service
  and every listener for the block duration. Rendering a login page is not a miss.

Traffic arriving over the NetBird overlay is exempt. A connection whose peer
address is in `--trusted-proxies` is exempt from the connection checks, because
a load balancer fronts many clients. Requests through it are checked against
the client address from `X-Forwarded-For`; only a request without that header
is exempt, since it can be keyed to nothing but the load balancer.

## Modes

- `off` (default): nothing is tracked.
- `observe`: sources are tracked and would-be refusals are counted in metrics and
  marked in the access log (`rate_limit`, `rate_limit_mode=observe`), but nothing
  is refused. Use it to size the limits before enforcing.
- `enforce`: refusals apply.

## Configuration

Zero disables an individual check.

| Flag                         | Environment variable                | Default |
| ---------------------------- | ----------------------------------- | ------- |
| `--ratelimit-mode`           | `NB_PROXY_RATELIMIT_MODE`           | off     |
| `--ratelimit-conn-rate`      | `NB_PROXY_RATELIMIT_CONN_RATE`      | 20/s    |
| `--ratelimit-conn-burst`     | `NB_PROXY_RATELIMIT_CONN_BURST`     | 40      |
| `--ratelimit-max-conns`      | `NB_PROXY_RATELIMIT_MAX_CONNS`      | 256     |
| `--ratelimit-request-rate`   | `NB_PROXY_RATELIMIT_REQUEST_RATE`   | 50/s    |
| `--ratelimit-request-burst`  | `NB_PROXY_RATELIMIT_REQUEST_BURST`  | 100     |
| `--ratelimit-miss-limit`     | `NB_PROXY_RATELIMIT_MISS_LIMIT`     | 30      |
| `--ratelimit-miss-window`    | `NB_PROXY_RATELIMIT_MISS_WINDOW`    | 1m      |
| `--ratelimit-block-duration` | `NB_PROXY_RATELIMIT_BLOCK_DURATION` | 10m     |
| `--ratelimit-max-hosts`      | `NB_PROXY_RATELIMIT_MAX_HOSTS`      | 20      |
| `--ratelimit-max-sources`    | `NB_PROXY_RATELIMIT_MAX_SOURCES`    | 65536   |

## Deployment notes

- Behind a layer 4 load balancer, enable `--proxy-protocol` so both layers see
  client addresses. A layer 4 balancer cannot add `X-Forwarded-For`, so without
  PROXY protocol every client shares the balancer's address. Adding it to
  `--trusted-proxies` exempts that address, which turns the limiter off for
  traffic through it.
- Behind an HTTP proxy that sets `X-Forwarded-For`, add it to
  `--trusted-proxies`. Its connections are exempt and requests are checked
  against the forwarded client address.
- Clients behind one NAT address share a source.
- State is held in memory per process, resets on restart, and is not shared
  between replicas. The table is bounded by `--ratelimit-max-sources`. When it is
  full, a source that is neither blocked nor holding connections is evicted to
  make room, even a recently active one. Blocked sources and sources holding
  connections are never evicted. If nothing can be evicted, new sources are
  refused.

## Metrics

- `proxy.ratelimit.decisions.total{layer, reason, mode}` counts refusals,
  including those observe mode let through.
- `proxy.ratelimit.blocks.total{cause, mode}` counts blocks started.
