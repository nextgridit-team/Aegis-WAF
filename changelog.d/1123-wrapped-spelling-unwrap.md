---
category: Security
title: The egress dial guards judge further wrapped address spellings by the address they embed
---
- **Further wrapped spellings are judged by their embedded destination.** The shared unwrap behind the AI provider dial guard, the upstream probe and the forwarding guard now also reads wrapped IPv6 spellings whose interface identifier carries a fixed marker under any prefix, and the deprecated IPv4-translated range. A wrapped spelling that can carry several embedded readings is judged by all of them, and the AI provider dial guard also keeps the wrapped form's own outer verdict, mirroring the other two guards: a wrapped form of a destination any of the guards refuses is now rejected before the connection opens on all three dial paths, while wrapped forms of legitimate public and private endpoints stay dialable.
- **Evidence.** New rows beside the existing wrapped-form tests in the guard test files pin both directions — wrapped refused destinations rejected, wrapped forms of legitimate endpoints kept dialable — and fail on the previous revision.
- **Upgrade note.** None. Deployments that reach upstreams or AI providers through wrapped spellings of legitimate addresses keep working.
