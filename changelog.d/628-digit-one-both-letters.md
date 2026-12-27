---
category: Fixed
title: Function-call exception no longer waives names that mix the two readings of the digit 1
---

- **Names that use the digit 1 for both `i` and `l` keep their weight.** The sensitive-name check behind the function-call exception for automation expressions (#484, #542, #565) read the digit 1 as one letter for the whole name, so a name that spells a credential word with both letters at once, such as `credent1a1s` or `sq11te_master`, still got the exception. It now reads the digit 1 as `i` or as `l` at each place it appears. Ordinary names that hold the digit 1 in either reading, such as `t0kenizer`, `adm1n` and `d1g1tal`, keep the exception.
