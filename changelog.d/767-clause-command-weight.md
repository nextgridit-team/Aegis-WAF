---
category: Security
title: Command words behind a clause sign keep their rule weight
---

- **A command word behind a semicolon or ampersand now keeps the weight of the Unix command rules unless it only reads or prints.** With `prose_confirmation` on, an ordinary word that is also a command name is set aside behind a semicolon or ampersand only when it names one of a few commands that with plain-word arguments just read or print (`tail`, `head`, `sort` and kin). Every other command word keeps the weight of rules 932230, 932235, 932250 and 932340 there, so such a request is refused in Block mode as without prose confirmation. The rest of the clause must still be plain words with no command name, option, path, variable, substitution, redirection or assignment. Words behind a comma or other sentence punctuation are set aside as before.
- **Upgrade note.** Job-advertisement sentences whose everyday word behind a semicolon names a command that can do more than read or print are now refused as known false alarms (33 recorded cases of the legitimate corpus, with issue #767 as the reason). Setting `prose_confirmation` to `off` restores the previous judgement for a policy at the cost of the confirmation for every plain sentence.
