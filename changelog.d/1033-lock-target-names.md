---
category: Security
title: LOCK statements count with qualified and quoted target names
---

- **Complete LOCK statements count in more spellings.** The shared statement check reads a LOCK target name that is schema-qualified, in any of its parts quoted, in every form of the verb — the short form, behind ONLY, behind TABLE and behind TABLES — and a quoted name directly behind LOCK without TABLE. A complete LOCK statement in those spellings, behind a semicolon or beside a sentence, keeps the weight of the statement rule 600152 in form, JSON and query values.
- **Ordinary sentences keep their requests.** Text that is not a complete statement a database would accept still passes: a sentence that continues behind such names, a mode clause no mode word ends, a name list another word breaks, a name a lone dot trails, or a single name with nothing behind it keeps the sentence confirmation, with the rule's weight listed in `prose_waived_rule_ids`. The bare single-name LOCK without a mode word stays a documented limit.
- **Evidence and measurement.** Engine tests refuse the recorded statements in form, JSON and query values behind a semicolon and beside a sentence, and keep ordinary sentences with the same words accepted with the rule's weight waived. The held-out set records ten attacks and three benign look-alikes for these spellings, before the change; the held-out replay blocks all ten attacks and keeps all three requests, and the Go test that replays the whole recorded set of this class through the engine holds the same verdicts for every case in it.
