# Netbird Reverse Proxy

The NetBird Reverse Proxy is a separate service that can act as a public entrypoint to certain resources within a NetBird network.
At a high level, the way that it operates is:
- Configured routes are communicated from the Management server to the proxy.
- For each route the proxy creates a NetBird connection to the NetBird Peer that hosts the resource.
- When traffic hits the proxy at the address and path configured for the proxied resource, the NetBird Proxy brings up a relevant authentication method for that resource.
- On successful authentication the proxy will forward traffic onwards to the NetBird Peer.

Proxy Authentication methods supported are:
- No authentication
- Oauth2/OIDC
- Emailed Magic Link
- Simple PIN
- HTTP Basic Auth Username and Password

## Management Connection and Authentication

The Proxy communicates with the Management server over a gRPC connection.
Proxies act as clients to the Management server, the following RPCs are used:
- Server-side streaming for proxied service updates.
- Client-side streaming for proxy logs.

To authenticate with the Management server, the proxy server uses Machine-to-Machine OAuth2.
If you are using the embedded IdP //TODO: explain how to get credentials.
Otherwise, create a new machine-to-machine profile in your IdP for proxy servers and set the relevant settings in the proxy's environment or flags (see below).

## User Authentication

When a request hits the Proxy, it looks up the permitted authentication methods for the Host domain.
If no authentication methods are registered for the Host domain, then no authentication will be applied (for fully public resources).
If any authentication methods are registered for the Host domain, then the Proxy will first serve an authentication page allowing the user to select an authentication method (from the permitted methods) and enter the required information for that authentication method.
If the user is successfully authenticated, their request will be forwarded through to the Proxy to be proxied to the relevant Peer.
Successful authentication does not guarantee a successful forwarding of the request as there may be failures behind the Proxy, such as with Peer connectivity or the underlying resource.

### Target access control

HTTP targets have an optional `access_action` setting, configured under
**Edit Target → Optional Settings → Access** in the dashboard:

| Value | Behavior |
| --- | --- |
| `inherit` | Use the service's authentication settings. This is the default. A service without authentication remains public. |
| `bypass` | Forward anonymously without prompting for service authentication. |
| `block` | Return HTTP 403, including for authenticated users. |

The longest matching Location prefix selects both the target and its access
action. Prefixes are literal and case-sensitive: `/api` also matches `/apiv2`,
while `/api/` only matches requests beginning with `/api/` and does not match
`/api` itself. Wildcards and regular expressions are not supported. A blocked
request or failed authentication never falls through to another target. Disabling
or deleting a target removes its rule, so a less-specific target may then match.

Service IP, country, and reputation restrictions still apply to bypassed paths.
Bypass is unavailable for private services and Agent Network targets. Bypassed
requests have no NetBird user identity; configured header-auth credentials,
NetBird session cookies, and client-supplied NetBird identity headers are still
removed before forwarding. Custom upstream headers remain target settings, so
consider their effect when making a target public.

Services using target access overrides reject ambiguous request paths, including
encoded separators and traversal segments, before forwarding. Path rewriting
continues to use the selected Location prefix after access checks.

Upgrade all proxies before using target access actions. Older proxies ignore
these actions and continue applying the service's authentication settings.
API updates that omit an existing Location's
`access_action` preserve its setting; send `"access_action": "inherit"` explicitly
to restore service authentication. Requests omitting all access actions cannot
remove or rename a controlled Location; use an updated client and explicitly
include the intended actions when changing those targets.

## TLS

Due to the authentication provided, the Proxy uses HTTPS for its endpoint, even if the underlying service is HTTP.
Certificate generation can either be via ACME (by default, using Let's Encrypt, but alternative ACME providers can be used) or through certificate files.
When not using ACME, the proxy server attempts to load a certificate and key from the files `tls.crt` and `tls.key` in a specified certificate directory.
When using ACME, the proxy server will store generated certificates in the specified certificate directory.

### DNS-01 challenge

The default ACME challenges (`tls-alpn-01` on port 443, `http-01` on port 80) require the CA to reach the proxy from the internet.
With `--acme-challenge-type dns-01` the proxy instead publishes a TXT record at `_acme-challenge.<domain>` through your DNS provider's API, so a proxy that is not reachable from the internet can obtain publicly trusted certificates, including wildcards.

Supported DNS providers (`--acme-dns-provider`): `cloudflare`, `route53` (AWS Route 53) and `gcloud` (Google Cloud DNS).
Credentials come from the provider's own environment variables, never from NetBird flags, and are read at startup, so rotating them needs a restart.
Plain environment values are visible to anyone who can inspect the container; prefer the file-based options below.

For a first test, use the Let's Encrypt staging directory (`--acme-dir https://acme-staging-v02.api.letsencrypt.org/directory`) to avoid production rate limits.

The proxy refuses to start when `dns-01` is selected without a provider, with an unknown provider, or without credentials: Cloudflare checks that credentials are set (an API token, or an email with a global API key), Route 53 checks that AWS credentials resolve, and Google Cloud DNS checks that a project is set and credentials are found.
None of them verifies permissions; those problems appear at the first order as a failed domain and a warning in the log.

Certificates are only ordered for service domains received from management; a handshake for any other name never starts an order.
Issuance runs in the background and usually takes 30 seconds to a few minutes.
A failed first order is retried with a backoff from 5 minutes up to 1 hour; a failed renewal keeps the current certificate and is retried at the next hourly check.
Certificates are renewed after two thirds of their lifetime (at most 30 days before expiry), and the old one is served until the new one is in place.
Certificates are ECDSA P-256 only. Unlike `tls-alpn-01`, no RSA certificate is issued for clients without ECDSA support.

The ACME account key is stored as `acme_dns01_account+key` in the certificate directory.
`--acme-dir`, `--acme-eab-kid` and `--acme-eab-hmac-key` apply as for the other challenge types, except that with `dns-01` the two EAB flags must be set together or the proxy refuses to start.
Certificates issued through DNS-01 record the directory they came from, so after `--acme-dir` changes (for example from staging to production) they are replaced automatically, with the old one served until the new one is issued.
Certificates issued through `tls-alpn-01` or `http-01` carry no such record and are kept as they are: delete them from the certificate directory to force new ones.

#### Wildcard certificates

By default a service domain such as `app.proxy.example.com` is covered by one certificate for `*.proxy.example.com` that all sibling services share.
Set `--acme-dns-wildcard=false` (`NB_PROXY_ACME_DNS_WILDCARD=false`) for one certificate per service domain.

Wildcards mean fewer orders and keep service names out of Certificate Transparency logs.
They also fit the usual layout where a wildcard record such as `*.proxy.example.com CNAME proxy.example.com` points services at the proxy.
With per-service certificates, each challenge record sits below a name that exists only through the wildcard, and on DNS hosts that follow RFC 4592 a name with records below it stops matching the wildcard while the record exists.
Cloudflare keeps answering from the wildcard in that case; other DNS hosts may not.

A wildcard covers exactly one label: `a.b.proxy.example.com` is not covered by `*.proxy.example.com` and gets `*.b.proxy.example.com`.
The proxy never orders a wildcard whose base is a public suffix (per the Public Suffix List) or a top-level domain; such names, for example `user.github.io`, get a certificate for the exact name.

A service that already has a certificate under its own name in the certificate directory, for example after a switch from `tls-alpn-01`, keeps serving it until its wildcard is issued.
That certificate is not renewed, and the domain stays pending or failed until the wildcard is in place, so check the log if the wildcard order keeps failing.

#### Delegating the challenge with a CNAME

By default the challenge record is written at `_acme-challenge.<domain>` itself and CNAME records there are ignored.
To delegate to a separate zone, set `--acme-dns-follow-cname` (`NB_PROXY_ACME_DNS_FOLLOW_CNAME=true`) and add a CNAME such as `_acme-challenge.proxy.example.com CNAME proxy.acme.example.net`; the provider then needs write access to the challenge zone only.
The proxy sets lego's `LEGO_DISABLE_CNAME_SUPPORT` from this flag, overriding any value in the environment.

With following on, each challenge name needs its own explicit CNAME.
In a zone with a wildcard record, names without one follow the wildcard's target and share one TXT name, which makes orders close in time fail and, on Google Cloud DNS, removes other TXT values at that name.

With split-horizon DNS, set `--acme-dns-resolvers` to public recursive resolvers so that CNAME lookups and the propagation check see what the CA sees.

#### Custom domains

The challenge type applies to every domain a proxy serves: with `dns-01` there is no fallback to `tls-alpn-01` or `http-01` for single domains.
A custom domain in a zone the provider credentials cannot write to, such as a customer's `app.customer.com`, gets a certificate only when its owner delegates the challenge with a CNAME as described above:

- With `--acme-dns-wildcard=false` the owner delegates `_acme-challenge.app.customer.com`.
- With wildcards on, the proxy orders `*.customer.com`, so the owner would have to delegate `_acme-challenge.customer.com`, which lets the proxy obtain a certificate for every name directly below their domain.

Without a delegation the order fails and is retried with the usual backoff.
A certificate for the domain that is already in the certificate directory keeps being served until it expires, but is not renewed.
Serve such domains from a proxy that uses `tls-alpn-01` or `http-01` instead.

#### Multiple replicas

Replicas that share the certificate directory share the account key and certificates. `--cert-lock-method` coordinates them as for the other challenge types, so one replica orders each certificate and the others pick it up, including renewals.

#### Tuning

Supported tuning variables, in seconds, with lego's defaults:

| Provider     | TTL                             | Propagation timeout                    | Polling interval                  |
|--------------|---------------------------------|----------------------------------------|-----------------------------------|
| `cloudflare` | `CLOUDFLARE_TTL` (120, minimum) | `CLOUDFLARE_PROPAGATION_TIMEOUT` (120) | `CLOUDFLARE_POLLING_INTERVAL` (2) |
| `route53`    | `AWS_TTL` (10)                  | `AWS_PROPAGATION_TIMEOUT` (120)        | `AWS_POLLING_INTERVAL` (4)        |
| `gcloud`     | `GCE_TTL` (120)                 | `GCE_PROPAGATION_TIMEOUT` (180)        | `GCE_POLLING_INTERVAL` (5)        |

Other lego variables are passed through but not tested by NetBird.

#### Cloudflare

Create an API token with **Zone / DNS / Edit** and **Zone / Zone / Read**, scoped to the zone of your service domains (or the challenge zone when delegating), and pass it as a file, such as a Docker or Kubernetes secret:

```yaml
services:
  proxy:
    environment:
      NB_PROXY_ACME_CERTIFICATES: "true"
      NB_PROXY_ACME_CHALLENGE_TYPE: "dns-01"
      NB_PROXY_ACME_DNS_PROVIDER: "cloudflare"
      CLOUDFLARE_DNS_API_TOKEN_FILE: "/run/secrets/cloudflare_dns_api_token"
    secrets:
      - cloudflare_dns_api_token

secrets:
  cloudflare_dns_api_token:
    file: ./cloudflare_dns_api_token.txt
```

`CLOUDFLARE_ZONE_API_TOKEN_FILE` optionally names a separate Zone / Zone / Read token. Alternatively, set the tokens themselves in `CLOUDFLARE_DNS_API_TOKEN` and `CLOUDFLARE_ZONE_API_TOKEN`. `CF_DNS_API_TOKEN` and `CF_ZONE_API_TOKEN`, with their `_FILE` variants, are accepted as aliases.

#### AWS Route 53

Credentials are resolved by the AWS SDK: environment variables, a shared credentials file (`AWS_PROFILE`, `AWS_SHARED_CREDENTIALS_FILE`), or an instance or IRSA role.
The SDK has no `_FILE` variant for the access keys; to keep them out of the environment, mount a credentials file as a secret and set `AWS_SHARED_CREDENTIALS_FILE`, or use a role.
With `AWS_ASSUME_ROLE_ARN`, startup checks only the base credentials. With static credentials:

```yaml
services:
  proxy:
    environment:
      NB_PROXY_ACME_CERTIFICATES: "true"
      NB_PROXY_ACME_CHALLENGE_TYPE: "dns-01"
      NB_PROXY_ACME_DNS_PROVIDER: "route53"
      AWS_ACCESS_KEY_ID: "AKIAEXAMPLEEXAMPLE"
      AWS_SECRET_ACCESS_KEY: "example-secret-access-key"
      AWS_REGION: "us-east-1"
      # Optional: skip the hosted zone lookup.
      # AWS_HOSTED_ZONE_ID: "Z0000000EXAMPLE"
```

With an EC2 instance role or EKS IRSA, leave out `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`; set `AWS_REGION` if the environment does not provide it.
The minimal IAM policy, with your hosted zone ID in place of `Z0000000EXAMPLE`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "route53:GetChange",
      "Resource": "arn:aws:route53:::change/*"
    },
    {
      "Effect": "Allow",
      "Action": "route53:ListHostedZonesByName",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "route53:ChangeResourceRecordSets",
        "route53:ListResourceRecordSets"
      ],
      "Resource": "arn:aws:route53:::hostedzone/Z0000000EXAMPLE"
    }
  ]
}
```

#### Google Cloud DNS

Create a service account with the `roles/dns.admin` role on the project that hosts the zone, and mount its key file into the container:

```yaml
services:
  proxy:
    environment:
      NB_PROXY_ACME_CERTIFICATES: "true"
      NB_PROXY_ACME_CHALLENGE_TYPE: "dns-01"
      NB_PROXY_ACME_DNS_PROVIDER: "gcloud"
      GCE_PROJECT: "example-project"
      GCE_SERVICE_ACCOUNT_FILE: "/etc/netbird/gcloud-dns.json"
    volumes:
      - ./gcloud-dns.json:/etc/netbird/gcloud-dns.json:ro
```

On GCE or GKE with workload identity, or anywhere Application Default Credentials are configured (`GOOGLE_APPLICATION_CREDENTIALS`), leave out `GCE_SERVICE_ACCOUNT_FILE`. `GCE_PROJECT` can then also be left out when the metadata server provides the project.


## Auth UI

The authentication UI is a Vite + React application located in the `web/` directory. It is embedded into the Go binary at build time.

To build the UI:
```bash
cd web
npm install
npm run build
```

For UI development with hot reload (served at http://localhost:3031):
```bash
npm run dev
```

The built assets in `web/dist/` are embedded via `//go:embed` and served by the `web.ServeHTTP` handler.

## Configuration

NetBird Proxy deployment configuration is via flags or environment variables, with flags taking precedence over the environment.
The following deployment configuration is available:

| Flag             | Env                              | Purpose                                                                                                                            | Default                                            |
|------------------|----------------------------------|------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------|
| `-debug`         | `NB_PROXY_DEBUG_LOGS`            | Enable debug logging                                                                                                               | `false`                                            |
| `-mgmt`          | `NB_PROXY_MANAGEMENT_ADDRESS`    | The address of the management server for the proxy to get configuration from.                                                      | `"https://api.netbird.io:443"`                     |
| `-addr`          | `NB_PROXY_ADDRESS`               | The address that the reverse proxy will listen on.                                                                                 | `":443`                                            |
| `-url`           | `NB_PROXY_URL`                   | The URL that the proxy will be reached at (where endpoints will be CNAMEd to). If unset, this will fall back to the proxy address. | `"proxy.netbird.io"`                               |
| `-cert-dir`      | `NB_PROXY_CERTIFICATE_DIRECTORY` | The location that certificates are stored in.                                                                                      | `"./certs"`                                        |
| `-acme-certs`    | `NB_PROXY_ACME_CERTIFICATES`     | Whether to use ACME to generate certificates.                                                                                      | `false`                                            |
| `-acme-addr`     | `NB_PROXY_ACME_ADDRESS`          | The HTTP address the proxy will listen on to respond to HTTP-01 ACME challenges                                                    | `":80"`                                            |
| `-acme-dir`      | `NB_PROXY_ACME_DIRECTORY`        | The directory URL of the ACME server to be used                                                                                    | `"https://acme-v02.api.letsencrypt.org/directory"` |
| `-acme-challenge-type` | `NB_PROXY_ACME_CHALLENGE_TYPE` | The ACME challenge type: `tls-alpn-01`, `http-01` or `dns-01` (see [DNS-01 challenge](#dns-01-challenge))                      | `"tls-alpn-01"`                                    |
| `-acme-dns-provider` | `NB_PROXY_ACME_DNS_PROVIDER` | DNS provider for `dns-01`: `cloudflare`, `route53` or `gcloud`. Required with `dns-01`                                             | `""`                                               |
| `-acme-dns-resolvers` | `NB_PROXY_ACME_DNS_RESOLVERS` | Comma-separated recursive resolvers (`host` or `host:port`) for the `dns-01` propagation check and CNAME lookups                | system resolvers                                   |
| `-acme-dns-wildcard` | `NB_PROXY_ACME_DNS_WILDCARD` | With `dns-01`, cover service domains with one wildcard certificate per parent domain. Set to `false` for one certificate per domain | `true`                                             |
| `-acme-dns-follow-cname` | `NB_PROXY_ACME_DNS_FOLLOW_CNAME` | With `dns-01`, follow a CNAME at each `_acme-challenge` name (see [Delegating the challenge with a CNAME](#delegating-the-challenge-with-a-cname)) | `false`                                            |
| `-oidc-id`       | `NB_PROXY_OIDC_CLIENT_ID`        | The OAuth2 Client ID for OIDC User Authentication                                                                                  | `"netbird-proxy"`                                  |
| `-oidc-secret`   | `NB_PROXY_OIDC_CLIENT_SECRET`    | The OAuth2 Client Secret for OIDC User Authentication                                                                              | `""`                                               |
| `-oidc-endpoint` | `NB_PROXY_OIDC_ENDPOINT`         | The OAuth2 provider endpoint for OIDC User Authentication                                                                          | `"https://api.netbird.io/oauth2"`                  |
| `-oidc-scopes`   | `NB_PROXY_OIDC_SCOPES`           | The OAuth2 scopes for OIDC User Authentication, comma separated                                                                    | `"openid,profile,email"`                           |
