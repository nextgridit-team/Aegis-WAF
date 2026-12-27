---
category: Fixed
title: Joined ambiguous endings and separated hash digits are refused in function-call expressions
---

- **Joined ambiguous field names keep their weight.** The sensitive-name check behind the function-call exception for automation expressions (#484, #542, #565) missed joined names whose ending is also an ordinary English word ending: `userpass`, `dbpass`, `userkey`, `sessionkey`, `userpin`, `usersalt`, `usertable` and `usersession`. An ambiguous ending (`key`, `keys`, `pass`, `pin`, `salt`, `salts`, `session`, `sessions`, `table`, `tables`) now counts behind an owner word (`user`, `db`, `session`, `account`, `admin`, `api`, `app`, `auth`, `client`, `customer`, `database`, `login`, `member`, `owner`, `profile`, `service`, `sys`, `system`), while ordinary words such as `timetable`, `portable`, `monkey`, `bypass`, `basalt` and `possession` keep the exception. A hash-algorithm name now also counts when underscores separate its digit run (`user_sha_256`, `user_md_5`), behind a two-letter owner prefix (`myhash`, `dbhash`, while `rehash` keeps the exception) or in an all-capital acronym (`USHA256`).
