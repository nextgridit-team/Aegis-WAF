---
category: Changed
title: The managed inspection pipeline is split into one file per stage
---
- **The managed inspection pipeline is split into one file per stage.** The buffered-signature-body reader, the interruption helper, the request stage, the parameter exclusions, the body stage, the prose decision and the XML stage now each live in their own file, with the driver left in the original file. Behavior, refusal messages, decisions and scores are unchanged.
