---
category: Security
title: Encoded request values keep the full weight of their matches
---
- **The exception for the element text of ordinary HTML is removed again.** It also applied to values that Aegis decodes itself, and there it could leave out the weight of a real match. It was in the `latest` image for a few hours on 2026-12-29 and in no release.
- **Known false alarms are back.** Some saved HTML texts are refused again, for example newsletter links with several parameters or `&amp;` between two ordinary words. The stored list of refused test cases names them. A new design follows in #1101.
