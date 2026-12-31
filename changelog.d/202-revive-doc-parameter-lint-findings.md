---
category: Changed
title: Revive documentation and parameter lint findings are cleared in non-test code
---
- **Documentation, unused parameters and HMAC writes follow the standard without behavior change.** Exported types, functions and methods across the gateway and command package now carry doc comments; unused handler, resolver and interface parameters are unnamed; four ACME error strings start lowercase per Go convention; and the alert-notification and TOTP HMAC writes acknowledge the `hash.Hash` never-error contract.
- **Evidence.** At commit `ecc11118`, the strict profile reports none of the findings this slice clears in the 23 changed files: 46 findings are removed there (42 revive and 4 staticcheck) from the 134 those files carried before. The remaining 88 findings in the same files (53 cyclop, 21 funlen, 14 revive) stay for later parts. Whole-repository totals move from 1662 to 1616 with no other file changing its findings. Focused package tests pass on the changed tree.
