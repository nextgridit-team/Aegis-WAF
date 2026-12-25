---
category: Fixed
title: Policies saved with zero trap-path and canary-trip weights now show a notice
---
- **The Policies page flags stored trap-path and canary-trip client-risk weights at zero and offers Restore defaults or Keep them off.** Trap-path weight scores requests to decoy routes legitimate clients never ask for; canary-trip weight scores requests carrying a planted decoy credential. The notice explains what the two signals do and that they are off now. Only **Restore defaults** changes values (trap_path 8, canary_trip 100), through the normal policy save with a new revision, history row and `policy.saved` audit; **Keep them off** leaves the stored spec and revision untouched and remembers the choice per policy across restarts and administrators (`policy.client_risk_zero_kept` audit). The policy list adds `client_risk_zero_weights_notice` and `POST /api/policies/{id}/client-risk-zero-weights/keep-off` records the keep-off choice.
- **Upgrade note.** No stored policy is changed on upgrade or load. Schema 48 only adds the `policy_notice_decisions` table; affected policies stay exactly as stored until an operator chooses on the Policies page.
