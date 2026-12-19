# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue. Use GitHub's private
vulnerability reporting for this repository (Security tab, "Report a vulnerability"). Include the
version, what you did and what happened. Do not include real gateway credentials or real flow
data.

## Read-only guarantee

The exporter sends the gateway exactly three kinds of request:

- `POST /api/auth/login`
- `POST /api/auth/logout`
- `POST {path prefix}/v2/api/site/{site}/traffic-flows` (a query; it changes nothing)

This is enforced in the code: the gateway client's HTTP transport refuses, without sending it,
any request that is not a `POST` to exactly the login path, the logout path or the traffic-flows
path of one site under the configured prefix (`allowTransport` in
`internal/unifi/client.go`). `TestTransportRefusesEverythingElse` in
`internal/unifi/client_test.go` sends other methods and paths through that transport and checks
that they fail and that the fake gateway receives nothing; `TestOnlyAllowedRequests` and
`TestOnlyAllowedRequestsEndToEnd` check the requests the whole program makes.

The exporter does not follow redirects, so credentials are never replayed to another host. The
login URL must be `https`, and certificates are verified unless you opt out. Run the exporter
with a view-only gateway account so that the gateway enforces the same limit.

Secrets (gateway password, Loki credentials, hash key) are accepted only from the environment
or from files, never as flags, and are masked in logs and in `--print-config`.

## Supported versions

Only the latest release is supported.
