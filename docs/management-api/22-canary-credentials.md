## Canary credentials

Canary credentials are minted decoy secrets planted per policy — a credential that appears in a trap-path response, a decoy config file or an HTML comment and exists nowhere else.
Aegis stores only the SHA-256 of each minted value (`value_hash`); the plaintext appears exactly once, in the mint response.
A lost value is recovered by revoking the canary and minting a new one — rotation is always mint-and-revoke, and a stored value is never rewritten in place.

- `GET /api/policies/{id}/canary-credentials`: the policy's active canaries, newest first — `{id, kind, placement, created_at, expires_at}`.
  Revoked canaries are excluded; the value and its hash are never returned by any route.
- `POST /api/policies/{id}/canary-credentials`: body `{kind, placement, expires_at?}`.
  `kind` is `api_key` (an `ak_live_…` key), `bearer` (a token) or `basic` (a `user:password` pair — the canonical value is the pair, and a request carrying it as a Basic Authorization header matches); `placement` (1–256 characters) names where the value is planted; `expires_at` is an optional future timestamp after which the canary stops matching (expired rows are kept as history and never match).
  The response `{id, kind, placement, value, expires_at}` carries the value once.
  A policy holds at most 20 canaries (400 `canary credential limit reached for this policy (20); revoke one before minting another`); an unknown policy returns 404.
  Mints audit `policy.canary_minted`.
- `DELETE /api/policies/{id}/canary-credentials/{cid}`: revokes the canary — it stops matching at the next policy change, leaves the listing and frees its slot under the 20-canary cap.
  The row stays, marked revoked, so the `canary_trip` alert details for trips it already caused still name its placement, and the `canary_trip:<id>` signals already on access rows stay readable.
  The response is `{"revoked":true}`; 404 when the id does not belong to the policy or was already revoked.
  Revocation audits `policy.canary_revoked`.

Matching runs on every request the policy's scope selects: the Authorization credential (bearer token, decoded basic pair and raw value), cookie values, other header values, and the bounded form/JSON body string fields Aegis already parses (a 256 KiB body prefix, at most 512 fields, JSON nesting depth 8, values of at most 512 bytes and at most 256 candidate strings per request; multipart and non-text bodies contribute nothing).
Each candidate is hashed once and looked up in the selected binding's compiled hash set, so watching is one hash per candidate; policies with no canaries skip the stage entirely.
The snapshot cache round-trips canaries with the binding, so the boot fast path matches exactly like a fresh load.
A trip changes nothing the client can see: the request is answered and forwarded ordinarily, and the access row gains one `canary_trip:<id>` signal per tripped credential — a value repeated across locations in one request (a header and a cookie, say) trips its credential once.

Trips feed client risk as the `canary_trips` contribution — the strongest signal, because the value exists nowhere but planted decoy content — with a default weight of 100 (configurable to 0 to disable, bounds 0–100 like the other weights).
Trips also drive the `canary_trip` alert-rule kind: a rule with that kind counts access rows carrying any canary trip in its window, and its alert details name the placement(s) that were harvested while the credential's row still exists — a revoked or expired canary keeps naming its placement, and a policy deleted with its canaries leaves only the count and the `canary_trip:<id>` signal.

All three routes are in the MCP operation catalog: the list is `read`, mint and revoke are `enforce`.
