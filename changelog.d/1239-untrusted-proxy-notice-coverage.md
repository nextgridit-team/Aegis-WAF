---
category: Security
title: The untrusted-proxy notice covers every client address header
---

- **The untrusted-proxy notice now counts a request whenever the visitor resolved to the transport peer while the request carried any header that names a client address.** The table covers the readable identity headers plus `Forwarded`, `True-Client-IP` and `X-Client-IP`; those three are watched for the notice only and never become identity sources.
- **The notice hint names the header most often seen and why it was not read.** The access-row signal carries the header and, when one applies, the reason, and the hint states them in front of the standing trusted_proxies advice; a request whose resolution stopped before its headers were read is counted with the header alone, keeping the standing advice.
- Direct visitors that send no client address header still never count, and the request-count, majority and source-address thresholds are unchanged.
