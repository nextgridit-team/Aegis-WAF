---
category: Security
title: The untrusted proxy notice covers more traffic where the visitor hides behind a proxy address
---
- **Wider notice coverage.** The `untrusted_proxy` protection-status notice now appears for two more traffic shapes in which the recorded client address is a proxy address: samples that mix proxied requests with requests from direct visitors, and requests from a trusted proxy that carry a supported client address header other than the configured `client_ip_header`. The notice's address cap counts the distinct source addresses of the requests whose client address header was not read as the visitor identity, so direct visitors that send no client address header no longer affect it.
- **New access-row signal.** A request from a trusted proxy that carried a supported client address header other than the configured one and still resolved to the proxy's own address records the `client_header_mismatched` signal. Such requests count toward the notice beside `client_header_untrusted`, and the notice's reason text now names both shapes.
- **Unchanged answers.** The notice thresholds, field names and counts keep their meaning; applications without such traffic carry no `untrusted_proxy` field, and legitimate requests record no signal.
