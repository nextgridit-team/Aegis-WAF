---
category: Fixed
title: More credential and system name spellings are refused in function-call expressions
---

- **More credential and system field names keep their weight.** The sensitive-name check behind the function-call exception for automation expressions (#484, #542) missed leetspeak digits inside a word (`pa55word`), hash-algorithm names (`sha256`, `md5`), truncated credential words (`pw`, `cred`, `pass`), joined names without a separator or capital (`userpwd`) and SQL Server system tables (`sysobjects`, `syscolumns`). It now reads digits as the letters they commonly stand for, recognizes those names, finds a listed word at the end of a longer word behind at least two letters, and lists the SQL Server system tables. `tokenizer`, `secretary`, ordinary words that merely begin like a listed word and short words such as `cmd` keep the exception.
