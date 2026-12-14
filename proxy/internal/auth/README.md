# Credential authentication limits

PIN and password credentials are accepted only in a POST form body. Query-string
credentials and credentials on other HTTP methods are ignored.

The proxy permits a burst of five credential checks per account and service,
then replenishes one check every six seconds (ten per minute). PIN and password
checks share the same budget. Five failed checks from one client IP in a
rolling five-minute window block that source for fifteen minutes. In-flight checks
reserve failure slots; blocked requests do not extend the cooldown. Successful
authentication clears that source's failure history. Infrastructure failures
consume the service budget without counting as incorrect credentials.

Header credentials are limited separately. A header value that already
verified is cached and never reaches the limiter, so a client whose credential
is cached is not throttled. Uncached values, including a correct credential
seen for the first time or after the service's mapping is reloaded, are checked
against a per-service budget of ten requests, replenished one per second,
before any argon2id work runs, and can be refused while that budget is empty. The same per-source failure rule applies: five rejected
values in five minutes block the source for fifteen minutes.

Throttled requests return HTTP 429 with a `Retry-After` delay in seconds. The
login page displays that delay. Existing authenticated sessions and other
authentication methods do not consume these credential budgets.

The client IP comes from the existing trusted-proxy resolution. Deployments
behind a load balancer must configure trusted proxies correctly; otherwise
visitors share the load balancer's source budget. Visitors behind the same NAT
also share a source budget for a service. IPv6 sources are grouped by /64,
since one client is routinely assigned a whole /64.

State is held in memory per proxy process and resets on restart. Multiple
replicas have independent budgets. State is bounded to 16,384 source entries and
4,096 service entries; when capacity is exhausted, new checks are denied until
idle entries expire. Active blocks are never evicted to admit a new source.

## Configuration

Each limit can be changed with a proxy flag or environment variable. Zero or
unset keeps the default.

| Flag                           | Environment variable                  | Default |
| ------------------------------ | ------------------------------------- | ------- |
| `--auth-failure-limit`         | `NB_PROXY_AUTH_FAILURE_LIMIT`         | 5       |
| `--auth-failure-window`        | `NB_PROXY_AUTH_FAILURE_WINDOW`        | 5m      |
| `--auth-block-duration`        | `NB_PROXY_AUTH_BLOCK_DURATION`        | 15m     |
| `--auth-form-check-interval`   | `NB_PROXY_AUTH_FORM_CHECK_INTERVAL`   | 6s      |
| `--auth-form-check-burst`      | `NB_PROXY_AUTH_FORM_CHECK_BURST`      | 5       |
| `--auth-header-check-interval` | `NB_PROXY_AUTH_HEADER_CHECK_INTERVAL` | 1s      |
| `--auth-header-check-burst`    | `NB_PROXY_AUTH_HEADER_CHECK_BURST`    | 10      |

The failure limit, window and block duration apply to PIN, password and header
checks alike. A negative value stops the proxy at startup.
