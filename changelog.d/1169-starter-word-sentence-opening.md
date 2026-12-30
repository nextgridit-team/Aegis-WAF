---
category: Security
title: A command-starting word that opens a line keeps its weight when a shell name follows it at a shell boundary
---

- **The sentence confirmation reads the first word of the rest of a line the way the rule's own boundary class reads a command name.** Behind a command-starting word that opens a line (time, watch, command, spelled with a capital first letter), the first word of the rest now ends at a shell boundary character glued to it, so a shell command name of the rule set's lists followed by such a character is read as the name at a boundary, and a rest whose first word carries one of those characters no longer reads as sentence continuation. Ordinary sentences with the same words keep passing: the reading applies to the first word of the rest only, and a separator in a later word keeps its waiver. The weight is kept whenever one of those characters is glued to the first word of the rest, whatever that word is; sentences of that shape pass because no rule reads them.
- **Evidence and measurement.** Engine tests cover both sides and fail without the change; the stored rule-set bytes are asserted unchanged. The new `command-starters-opening` held-out set blocks its recorded attacks with its benign look-alikes allowed, and every other recorded held-out set blocks the same attacks with the same benign look-alikes allowed.
