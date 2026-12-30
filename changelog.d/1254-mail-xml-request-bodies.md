---
category: Security
title: Mail protocol commands in XML request bodies are scored
---

- **XML request bodies join the mail-command family's targets.** Element text and attribute values of an `application/xml` body are read by the mail-command rules, in the same target form the sibling statement families already carry and with the same transform; a value written behind XML character references is resolved by the engine's own parse before the rules run, and the argument placements the family always read keep their scoring.
- **Every detection family's carrier coverage is pinned.** A new coverage walk sends each family's recorded attacks through every request carrier the engine offers — query, form field, JSON value and name, multipart field, plain text body, XML element text, XML attribute, cookie, header and path — and fails when a family rule does not match in a carrier the family reads, or matches in a carrier the family's recorded table lists as not read with its reason. A family file without an entry fails the walk, so a new family records its carrier coverage where it lands.
- **Evidence and measurement.** The walk fails without the target widening on the mail-command family's XML carriers; the complete efficacy measurement before and after shows the same true-positive and false-positive results, with no legitimate request changing from allowed to refused.
