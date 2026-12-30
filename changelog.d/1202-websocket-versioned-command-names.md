---
category: Security
title: WebSocket message pre-check counts version-numbered command spellings as the name
---
- **Message pre-check.** The cheap first check on client WebSocket text messages now treats a version-numbered spelling of a rule-set command name — the shape of python3.11 or gcc-12 — as the name itself at a command position, so such spellings reach the full managed-signature and custom-rule inspection the way the bare name and hyphenated spellings already do. The both-sides test that walks every name in the rule data gains these spellings, plus further glued and quoted-value shapes, and records by name which engine-matched spellings stay cheap and why, so a rule-set update that changes the picture fails the test instead of opening a silent gap.
- **No settings change.** The per-socket full-check budget, the close decisions and every existing signal are unchanged; the pre-check only decides which messages reach them. On the published measurement corpus the share of ordinary messages that go to the full check is unchanged by this widening, and the corpus's benign messages still pass.
