---
category: Security
title: The egress dial guards judge marker-based wrapped address spellings by every address they embed
---
- **Marker-based wrapped spellings are judged by every address they embed.** The shared unwrap behind the AI provider dial guard, the upstream probe and the forwarding guard now also reads wrapped IPv6 spellings whose interface identifier carries a fixed marker under any prefix, including spellings that set the interface identifier's own low bits. The unwrap reports every embedded reading a spelling carries — the marker reading beside the prefix-family readings — and each guard refuses when the spelling itself or any embedded reading is refused, so wrapped forms of refused destinations are rejected before the connection opens on all three dial paths while wrapped forms of legitimate public and private endpoints stay dialable.
- **Evidence.** New rows beside the existing wrapped-form tests in all three guard test files pin both directions — wrapped refused destinations rejected, wrapped forms of legitimate endpoints kept dialable, and compound spellings judged by every reading — and fail on the previous revision.
- **Upgrade note.** None. Deployments that reach upstreams or AI providers through wrapped spellings of legitimate addresses keep working.
