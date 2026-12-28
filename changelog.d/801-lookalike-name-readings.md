---
category: Fixed
title: Function-call exception no longer waives sensitive names spelled with look-alike characters
---

- **Names that spell a credential or system word with characters the fixed readings did not cover keep their weight.** The sensitive-name check behind the function-call exception for automation expressions (#484, #542, #565, #628) read a field name through a fixed set of readings, so a name whose spelling fell between them still got the exception. The name is now also read as a whole: letters that look alike are read interchangeably, a digit is read as each letter it commonly stands for, and a digit run is read either as those letters or as a separator the word is joined across, wherever it stands in the name. A hash-algorithm word is found in front of its digit run in those spellings too. Ordinary names, including ordinary leetspeak spellings such as `t0kenizer`, `adm1n` and `t1metable`, keep the exception.
