# Compatibility

The exporter reads the same internal endpoint that the gateway's own **Flows** page uses. Ubiquiti
does not document it and may change it in any Network release. This page records what has been
measured, on which hardware, and how the exporter's defaults follow from it.

If the gateway's answer stops looking like a flow list, the exporter fails the poll with
`unexpected response shape` and `/readyz` goes stale. It does not report "no flows".

## Tested

| Gateway | Network application | Result |
|---|---|---|
| Dream Machine SE | 10.x | Works. All measurements below are from this gateway. |

Reports for other models and versions are welcome: open an issue with the model, the Network
version and what you saw. Do not paste real flow data.

## API key authentication

> **Partly verified.** API key authentication (`UFE_UNIFI_API_KEY`) is implemented, tested
> against the fake gateway, and has been run once against the gateway model above. What access a
> key carries is not yet known.

| Question | Status |
|---|---|
| Does the flow-list endpoint accept an API key in the `X-API-KEY` header? | Observed once, on the gateway model above: a request carrying only that header, with no login, cookie or CSRF token, got HTTP 200 and the usual response shape. One observation; not repeated on other models or versions. |
| Does the exporter work in key mode against a real gateway? | Run once, on the gateway model above, with a key created by an administrator account: 5 minutes, 6 polls, no poll errors, 221 blocked flows exported, clean shutdown. Not repeated on other models or versions, and not run for longer. |
| What access does a key carry, and can a view-only account create one? | On the gateway model above, the Network application offered a view-only account no way to create an API key, so the key used in the run above was created by an administrator account. What that key can do beyond reading the flow list has not been tested. Assume a key grants more than the view-only password does. |

## What the gateway provides

Measured on one home network over 24 hours (about 22,500 flow records) and a two-hour sampling run.

- **Only blocked flows are stored** when flow logging is set to "Blocked Traffic Only". Asking for
  `allowed` returns nothing.
- **Retention** is between 14 and 30 days.
- **One record can stand for many connections.** Each record has a `count`; the 22,500 records
  covered about 59,900 connections.
- **Records change after they first appear.** 6.7% of records had their `count` grow. Every
  growth happened while the record was under 15 minutes old; none was seen later in the two
  hours.
- **Records can appear late.** About 9% were first listed 5 to 15 minutes after their start time.
- **The list is capped at 10,000 records per query.** The gateway reports that more exist, and the
  exporter then splits the time window.
- **Sessions expire** after roughly two hours. The exporter logs in again by itself.
- **Request rate:** ten requests back to back were all answered. The exporter makes one or two a
  minute at home scale.

### Values seen

| Field | Values |
|---|---|
| `action` | `blocked` |
| `risk` | `low`, `medium`, `high` |
| `direction` | `outgoing`, `incoming`, `local` |
| `protocol` | `UDP`, `TCP`, `ICMP`, `GRE` |
| `policy_type` / `policy_internal_type` | `PROTECTION` / `REGION_BLOCKING`, `AD_BLOCKING` / `AD_BLOCKING`, `FIREWALL` / `FIREWALL_POLICY`, `CONTENT_FILTERING` / `OLD_CONTENT_FILTERING`, `INTRUSION_PREVENTION` / `SIGNATURE` |

Every record carried exactly one policy.

### Filters

The gateway rejects a filter value it does not know with HTTP 400, so a wrong value fails every
poll.

- `--risks`: `low`, `medium` and `high` are accepted. `critical` is rejected.
- `--policy-types`: use the outer type, such as `PROTECTION` or `INTRUSION_PREVENTION`. The inner
  type (`REGION_BLOCKING`) is rejected.
- `--actions` and `--directions` take the lower-case values in the table above.

## How the defaults follow

| Default | Reason |
|---|---|
| `watch` 30m | Growth was only seen in the first 15 minutes; 30 minutes doubles that. |
| `settle` 15s | Keeps the newest, still-forming records out of a poll. Late records are caught by the watch window, not by settling. |
| `poll-interval` 60s | About 16 new records a minute at this volume: one page per poll. |
| `page-size` 1000 | The whole 30-minute window (about 500 records here) fits in one request. |
| `max-lookback` 1h | Bounds the catch-up after an outage; far inside the gateway's retention. |

## Not covered

- Other gateway models, standalone controllers and Network versions before 10.
- Flow logging set to include allowed traffic. The exporter supports it, but its volume and
  behaviour have not been measured.
- Sites other than `default`.
