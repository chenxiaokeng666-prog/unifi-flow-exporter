# Shape of a traffic-flows record

Field names, JSON types and how often each field is present, as observed on a UniFi Dream Machine
SE (see `docs/compatibility.md`). This file holds names and types only — no values from any real
network. The fake gateway serialises records in exactly this shape.

Response envelope: `data` (array of records), `has_next` (bool), `or_more` (bool), `page_number`
(int), `total_element_count` (int), `total_page_count` (int).

| Field | Type | Present |
|---|---|---|
| `id` | string (36 chars) | always |
| `time` | int (epoch ms) | always |
| `action` | string (`blocked`, `allowed`) | always |
| `risk` | string (`low`, `medium`, …) | always |
| `direction` | string (`incoming`, `outgoing`, `local`) | always |
| `protocol` | string (`TCP`, `UDP`, `ICMP`, …) | always |
| `count` | int | always |
| `service` | string | usually (absent for ICMP) |
| `flow_start_time`, `flow_end_time` | int (epoch ms) | about half |
| `duration_milliseconds` | int | about half |
| `next_ai` | array (empty when observed) | always |
| `application.app`, `application.cat` | int | some |
| `traffic_data.bytes_total`, `traffic_data.packets_total` | int | most |
| `traffic_data.bytes_rx`, `bytes_tx`, `packets_rx`, `packets_tx` | int | rare |
| `in.network_id`, `in.network_name` | string | most |
| `out.network_id`, `out.network_name` | string | about half |
| `source.id`, `source.ip`, `source.zone_id`, `source.zone_name` | string | always |
| `source.port` | int | usually (absent for ICMP) |
| `source.mac`, `source.network_id`, `source.network_name`, `source.subnet` | string | when the source is local |
| `source.client_name`, `source.client_oui`, `source.host_name` | string | when the source is a known client |
| `source.client_fingerprint` | object (ignored by the exporter) | when the source is a known client |
| `source.device_name`, `source.device_model` | string | when the source is a UniFi device |
| `source.region` | string (two-letter country) | when the source is outside |
| `destination.id`, `destination.ip` | string | always |
| `destination.zone_id`, `destination.zone_name` | string | nearly always |
| `destination.port` | int | usually (absent for ICMP) |
| `destination.domains` | array of string (may be empty) | always |
| `destination.mac` | string | when the destination is local |
| `destination.device_name`, `destination.device_model` | string | when the destination is a UniFi device |
| `destination.region` | string (two-letter country) | when the destination is outside |
| `policies[].name`, `policies[].type`, `policies[].internal_type` | string | always (one policy per record observed) |
| `policies[].id` | string | some |
| `policies[].ips_category` | string | intrusion-prevention flows |
| `ips.signature`, `ips.signature_class`, `ips.category_name`, `ips.description` | string | intrusion-prevention flows |
| `ips.signature_id`, `ips.session_id` | int | intrusion-prevention flows |
| `ips.relevant_cve`, `ips.affected_product`, `ips.alarm_category_potential_risk`, `ips.advanced_information` | string | intrusion-prevention flows |
| `ips.enhanced_detection` | bool | intrusion-prevention flows |

Policy `type` / `internal_type` pairs observed: `PROTECTION` / `REGION_BLOCKING`, `AD_BLOCKING` /
`AD_BLOCKING`. More are listed in `docs/compatibility.md`.
