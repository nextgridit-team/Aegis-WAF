---
category: Added
title: Warn when a country rule refuses devices on your own network
---
- **The policy editor warns** when Geo blocking with Unknown location behavior Block would refuse private, loopback or link-local addresses that no allow entry covers, naming the ranges still uncovered as the form is edited.
- **The Live page notice** names the refused network, the application and how often, with one confirmed click to add the network to the policy's allow entries. The confirmation says first whether those allow entries skip only the country rule or every WAF protection. Nothing is allowed automatically, an address that arrived through an untrusted forwarding header never raises the offer, and a refusal decided on an unreliable client identity keeps the notice with its cause but offers no allow action.
- **The request explanation and agent answers** name the same reason `private_address_country_block` and the same remedy `allow_local_network`, carried out by `POST /api/policies/allow-private-network` (MCP `enforce` scope, with the usual simulation receipt).
