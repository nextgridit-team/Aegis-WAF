## Private-address refusals and the allow-network action

Private client addresses have no country and count as an unknown location, so a policy whose country rule refuses unknown locations refuses them (`geo_block`) unless its allow entries cover their network (issue #1396).
The live summary reports those refusals under `private_refusals` (`GET /api/live-traffic/summary`, MCP tool `get_attack_summary`), the request explanation names the same reason and remedy, and `POST /api/policies/allow-private-network` is the confirmed click that adds the network to the allow entries of the policies the notice named.

- `POST /api/policies/allow-private-network` adds one local network to the CIDR allow list of one to eight policies, in one transaction.
  The required MCP scope is `enforce`, and the mutation takes the usual simulation receipt (`simulate_rule_impact` on this route, method and input).
  The body is `{site_id, network, policies:[{id, revision}]}`: `site_id` names the application, `network` an address or CIDR inside a private, loopback or link-local range (anything else is refused with 400, so this route never adds a public range), and `policies` the exact policy ids and revisions the notice offered, each once.
  Every policy must be assigned to that application; a policy changed since the offer returns 409, an unknown application 404, and a policy whose allow list already covers the network is left unchanged.
  A policy whose allow list already holds 128 entries is refused with 400 before anything is saved.
  Each changed policy is saved through the ordinary policy save path (validation, revision history, composition checks and the `policy.saved` audit), and the action is audited once more as `policy.private_network_allowed` with the application, the network and the policy ids.
  It returns `{network, policies:[{id, revision, changed}]}`.
  A scoped administrator may name only applications in its own scope.
  Nothing is allowed automatically: the route acts only on an explicit, revision-checked request, and an address that arrived through an untrusted forwarding header is never a recorded client address, so it never produces the offer.
  A refusal decided on an unreliable client identity (a trusted proxy whose request arrived without a usable forwarding chain) records `identity_unreliable: true` in its `network_access`; allow entries never apply to such an identity, so its notice keeps the shared reason and names the forwarding chain cause, with no `operation`, `addable` false and `policies` omitted.
- The live summary's `private_refusals` notice carries `reason` `private_address_country_block` and a `remedy` `{code, text, operation?, allow_scope?, policies?, addable?}` whose `code` is `allow_local_network`; the request explanation's `remedy` object is the same `{code, text}` and its `reasons` list carries the same reason code. When the recorded decision used an unreliable identity, the remedy text names the forwarding chain cause and the notice offers no allow-network action.
