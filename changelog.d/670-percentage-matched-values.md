---
category: Security
title: The percentage exception reads the value of every rule match
---

- **Each form of a value that rule 942100 matched now decides for itself.** The percentage-text exception of prose confirmation (#483) keeps the rule's weight out only while the text of the match at hand is ordinary text with a percentage in front of a bracket, and the engine can match one argument on several forms of its value. Where a form cannot be read as percentage text, its weight counts, as it does with the confirmation off. Ordinary percentage texts keep their requests, alone or repeated, including texts with characters outside ASCII that the engine escapes and decodes again on the way through its transformation chain.
- **Evidence and measurement.** Engine tests keep the weight on the recorded shapes as single values and beside a clean value in both orders, with the confirmation off as the control, while clean pairs and accented texts keep their waiver listed in `prose_waived_rule_ids`. Held-out replay (`tests/efficacy.py --heldout-only`): the set `percentages` blocks 39/39 attacks with 9/24 benign blocked, the same nine look-alikes with a one-word remark as before the change; every other held-out set keeps its exact result, and the whole held-out corpus blocks 2166/2167 attacks with 83/1743 benign blocked, against 2162/2167 before.
- **Upgrade note.** No configuration change is needed. Setting `managed_signatures.prose_confirmation` to `off` counts every hit as before.
