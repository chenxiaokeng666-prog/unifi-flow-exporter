# unifi-flow-exporter

A small, read-only exporter of UniFi gateway traffic flows. It polls the gateway's
flow list and writes each flow as a JSON line to Loki-compatible stores and stdout,
with Prometheus counters.

**Status: pre-release.** Nothing here is usable yet.

Licensed under the Apache License 2.0.
