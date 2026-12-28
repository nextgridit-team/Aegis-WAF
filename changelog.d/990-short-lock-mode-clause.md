---
category: Security
title: Short LOCK statements count without a mode clause in every name-list spelling
---

- **Complete short LOCK statements count in more spellings.** The shared statement check reads the short LOCK form — the one without TABLE — with its mode clause optional, in every spelling the verb grammar allows: a comma-separated name list, the ONLY marker, a star marker and NOWAIT, mirroring the LOCK TABLE path, which already reads the mode clause as optional. A complete short LOCK statement in those spellings, behind a semicolon or beside a sentence, keeps the weight of the statement rule 600152 in form, JSON and query values.
- **Ordinary sentences keep their requests.** Text that is not a complete statement a database would accept still passes: a sentence that continues behind the names, a bare single-name LOCK without a mode word, or a mode clause no mode word ends keeps the sentence confirmation, with the rule's weight listed in `prose_waived_rule_ids`. The bare single-name LOCK without a mode word stays a documented limit.
- **Evidence and measurement.** Engine tests refuse the recorded statements in form, JSON and query values behind a semicolon and beside a sentence, and keep ordinary sentences with the same words accepted with the rule's weight waived; the new cases fail without the change. Held-out replay at the head of the change: the set blocks 94 of 94 attacks with 0 of 40 benign cases blocked; every other held-out set keeps its recorded result.
