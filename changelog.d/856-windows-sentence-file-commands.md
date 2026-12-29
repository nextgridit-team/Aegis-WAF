---
category: Security
title: Windows sentence words that name a file-acting command always count
---

- **A capitalized word that begins a line is set aside only when it names no command that, with plain words behind it, can read or write a file or start one.** The Windows sentence confirmation of `managed_signatures.prose_confirmation` set every listed program word aside on a line that goes on as a sentence without an option, path, file name, address, variable or bracket. It now sets aside only the words of that list that name no such command — a read-only PowerShell alias or no program at all: `GM`, `Remote`, `Te`, `Tracker` and `Update`. A line that begins with any other program name always counts, whatever the rest of the line looks like. Ordinary sentences that begin with the kept words, such as `Update: the meeting moved`, still pass, and lines in lower case always counted anyway.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default. A message line that begins with a program word outside the kept group now keeps the weight of rules 932125, 932370 and 932380 in Block mode; setting `managed_signatures.prose_confirmation` to `off` counts every such line, as before.
