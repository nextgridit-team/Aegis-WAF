---
category: Fixed
title: The sentence check for rule 932235 reads each line as the rule does
---

- **Command weight is kept when command syntax surrounds the word.** Prose confirmation for CRS 932235 now reads a line the way the rule reads it before setting the word "time" aside, so a command on that line keeps its weight while ordinary sentences and plain HTML text still pass.
- **Evidence.** Hits that are not set aside stay in the rule IDs as before; confirmed sentences stay in `prose_waived_rule_ids` and carry the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default; setting it to `off` restores the previous behavior together with the rest of prose confirmation.
