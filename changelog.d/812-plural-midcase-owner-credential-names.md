---
category: Fixed
title: More credential name spellings are refused in function-call expressions
---

- **Plural, plural-owner and mixed-case credential names keep their weight.** The sensitive-name check behind the function-call exception for automation expressions (#484, #542, #565, #632) missed plural endings (`userpins`, `userpasses`), a capital inside the name (`uSeRpass`, `uSERpass`, `userpAss`), a mixed-case hash acronym (`Usha256`), plural owner words (`userspass`, `systemstable`) and longer ordinary endings behind an owner word (`userpassport`). An ambiguous ending (`key`, `keys`, `pass`, `passes`, `pin`, `pins`, `salt`, `salts`, `session`, `sessions`, `table`, `tables`) now counts directly behind an owner word or its plural, anywhere in the joined name with underscores and capitals ignored and further letters allowed after it, and a hash acronym counts when the letters in front of the hash word are capitals, so `USHA256` and `Usha256` count while `pasha256` keeps the exception. Ordinary names such as `passport`, `timetable`, `bypass`, `monkey`, `pasha256` and `uSeRname` keep the exception.
