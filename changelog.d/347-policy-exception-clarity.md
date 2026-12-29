---
category: Changed
title: Policy editor names the blast radius and offers Observe-first for scoped exceptions
---

- **Save policy shows the affected application count.** The sticky save bar now names how many distinct applications the policy affects directly beside the Save policy button, updating as application assignments change.
- **Scoped exceptions on a Block-mode policy offer Observe-first.** When a save adds, changes or removes a scoped exception while the policy and managed signatures are in Block mode, a styled dialog offers Save in Observe mode (record matches without blocking), Save in Block mode, or Cancel; cancelling saves nothing and an unchanged exception list does not prompt.
- **Restore and rule-set Return use in-system dialogs.** Policy history Restore and the rule-set update Return confirmation replace native browser prompts with a styled dialog labelled by its heading, keeping focus inside and returning focus to the invoking control.
