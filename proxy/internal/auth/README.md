# Credential authentication limits

PIN and password credentials are accepted only in a URL-encoded
(`application/x-www-form-urlencoded`) POST body. Query-string credentials,
multipart and other body encodings, and credentials on other HTTP methods are
ignored. The encoding is restricted because it is the one AppSec inspection can
redact before mirroring a request to the engine.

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
against a per-service budget of ten checks, replenished one per second,
before any argon2id work runs, and can be refused while that budget is empty.
Each uncached value a request presents spends one check, so a request carrying
three header values spends three. The same per-source failure rule applies,
counting each rejected value: five rejected values in five minutes block the
source for fifteen minutes. A request that starts with a free failure slot is
checked in full, so a source can exceed five by one less than the number of
values in its last request before the block.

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
4,096 service entries. When the source table is full, a new source evicts one
that is neither blocked nor mid-check, losing its failure history; every check
still spends its service budget, so eviction does not speed up guessing. Active
blocks are never evicted; if nothing can be evicted, new checks are denied
until entries expire. A full service table denies checks for new services.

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
