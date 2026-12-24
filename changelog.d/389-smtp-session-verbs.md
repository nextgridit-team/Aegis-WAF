---
category: Added
title: The detection pack catches SMTP session verbs injected after a line break
---

- **New pack rule 600022 (class `mail-command`).** After a CR LF or LF, it scores `QUIT` or `NOOP` alone on the line, and `HELO`, `EHLO` or LMTP `LHLO` followed by a dotted host name or an address literal (`[192.0.2.1]`, `[IPv6:…]`). Verbs are upper case, as for rule 600020. A line that continues into prose ("QUIT SMOKING NOW", "HELO is the SMTP greeting") and words such as "QUITO" do not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get this rule with the next community feed release. A field where users paste raw SMTP transcripts can now score. Exclude rule 600022, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.
