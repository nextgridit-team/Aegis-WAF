---
category: Security
title: The untrusted-proxy notice reads every value of a repeated client address header
---

- **The untrusted-proxy notice now reads every value a repeated client address header carries, not only its first line.** A request whose header arrives on several lines with a blank first line still counts as carrying that header, so the notice records the signal for it.
- **The notice hint keeps naming the header and reason it saw.** A repeated configured header whose values did not supply the visitor identity is named with the standing value reason.
- Headers that carry only blank values still never count, and the request-count, majority and source-address thresholds are unchanged. How the visitor address itself is resolved is unchanged.
