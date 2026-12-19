# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue. Use GitHub's private
vulnerability reporting for this repository (Security tab, "Report a vulnerability"). Include the
version, what you did and what happened. Do not include real gateway credentials or real flow
data.

## Read-only guarantee

With a user name and password, the exporter sends the gateway exactly three kinds of request:

- `POST /api/auth/login`
- `POST /api/auth/logout`
- `POST {path prefix}/v2/api/site/{site}/traffic-flows` (a query; it changes nothing)

With an API key it sends only the last one: the transport refuses the login and logout paths in
that mode.

This is enforced in the code: the gateway client's HTTP transport refuses, without sending it,
any request that is not a `POST` to exactly the login path, the logout path or the traffic-flows
path of one site under the configured prefix (`allowTransport` in
`internal/unifi/client.go`). `TestTransportRefusesEverythingElse` in
`internal/unifi/client_test.go` sends other methods and paths through that transport and checks
that they fail and that the fake gateway receives nothing; `TestOnlyAllowedRequests` and
`TestOnlyAllowedRequestsEndToEnd` check the requests the whole program makes.

The exporter does not follow redirects, so credentials are never replayed to another host.
The API key, when used, is sent in the `X-API-KEY` header of the traffic-flows request to the
configured gateway and nowhere else: not to another host, not to another path, and not over a
redirect. `TestAPIKeyTransportAllowsOnlyFlows` and `TestAPIKeyRedirectIsNotFollowedAndKeyNotForwarded`
check this. A key may carry the access of the account that created it, but this is not verified (see
[docs/compatibility.md](docs/compatibility.md)); keep it as secret as a password. The
login URL must be `https`, and certificates are verified unless you opt out. Run the exporter
with a view-only gateway account so that the gateway enforces the same limit.

Secrets (gateway password, API key, Loki credentials, hash key) are accepted only from the environment
or from files, never as flags, and are masked in logs and in `--print-config`.

## Supported versions

Only the latest release is supported.
