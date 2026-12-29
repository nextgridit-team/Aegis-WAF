---
category: Security
title: A command name behind a command-starting word keeps its weight at every boundary the rule source reads
---

- **The compiled engine's view of rule 932340 now reads the same characters as the rule source behind a word that can start another command.** The boundary the engine's view places after the name of a shell command (the character class that ends the name) is spelled so it survives the engine's compile of case-insensitive patterns unchanged, and a command name that stands directly between quotes behind such a word is read as well. The stored set bytes, digest, rule ids and the confirmation behavior stay unchanged: as with the word continuation of command_word_continuation.go, only the copy the engine compiles from is extended.
- **A source test keeps the spelling.** A character class of one of our own patterns that the engine compiles case-insensitively no longer ends in a literal hyphen, and a test walks the shipped detection pack and every pattern piece the engine extensions inject, failing when one does, so the class cannot change meaning again.
- **Evidence and measurement.** Engine tests cover both sides and fail without the change; the stored rule-set bytes are asserted unchanged. The new `command-starters-boundary` held-out set blocks its recorded attacks with its benign look-alikes allowed, and every other recorded held-out set blocks the same attacks with the same benign look-alikes allowed.
