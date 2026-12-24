---
category: Changed
title: Prose confirmation accepts percent-encoded prose in multipart and JSON values
---

- **An encoded sentence is waived like the same sentence as a query value.** Prose confirmation tested only an argument's raw value. Query and urlencoded-form values arrive decoded, but a multipart part or a JSON string from a client that percent- or plus-encoded the text does not. CRS's `urlDecodeUni` transformation decodes it and the SQLi/XSS regex rules match the words, while the waiver saw `%20` and declined, so "union was a great select" passed as `?q=` and blocked as a multipart field. Such a value now also qualifies when exactly one URL-decoding makes it plain prose with no `%` left; libinjection checks the decoded text, the 4 KiB bound applies to the raw value, and libinjection's own rules and every other family still count. Double-encoded values and values that are not prose after one decoding score as before.
- **Upgrade note.** This is on by default for every policy with prose confirmation on. To restore the previous behaviour for a policy, set `managed_signatures.prose_confirmation_decoded` to `off`. Cost on the in-process benchmark: within noise; the decoding runs only for values a 941/942 regex rule matched, once the threshold was reached.
