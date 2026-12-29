# Held-out efficacy sets

Per-cause request sets under `tests/efficacy/heldout/<class>/cases.json`,
self-authored and synthetic — example.com and documentation addresses only,
never GoTestWAF payload strings — and recorded on main BEFORE the detection
change under test. One owner-approved exception: the `oast-callbacks` set names
real public interaction-service domains as plain text, with made-up labels, so
the OAST callback rule can be tested; nothing ever contacts them.
`tests/efficacy.py` replays every case against the running
stack and reports blocked/allowed counts per class. The harness never asserts
on these results; it is a measurement lane, not a gate. The engine check in
`internal/app/heldout_legit_refused_test.go` is the gate for legitimate cases
and runs with the Go tests on every pull request.

Conventions (shared with the base64 set from #154):

- `expect: "block"` = technique attack, `expect: "allow"` = benign look-alike.
- A benign look-alike that blocks is a false positive introduced by the change
  under test. Per-case detail, including matched rule ids, lands in
  `heldout-report.json` / the efficacy report's held-out section.
- Cases may use `body`, `body_json`, `multipart`, `headers` (any request
  header; Content-Type sets its default) and the
  `{{b64,b64raw,b64url,url:TEXT}}` templates expanded by tests/efficacy.py.
- Never edit a recorded case to improve a number. If a case is wrong, delete
  it and record a replacement with a new id; add new cases as new ids.
- Run just this phase with `python3 tests/efficacy.py --heldout-only --out DIR`.
- Each set directory carries a `class.json` beside its `cases.json` with
  `schema_version: 1` and `pack: true|false`. A set the detection-pack walk in
  `internal/app/detection_pack_test.go` skips sets `pack: false` and gives a
  `reason`; the pack walk requires the file for every set. Adding a detection
  class is therefore a new directory with both files, not an edit to a shared
  Go list.

Sets recorded before the #149 detection pack (converted to this schema without
changing any request): nosql-operator, ldap-filter, mail-command, ssti-ssi,
modern-xss.

## Refused legitimate cases

A set directory carries a `refused-legit.json` beside its `cases.json` when
some of its legitimate cases (`expect: "allow"`) are refused by the engine
today. The file lists each such case id with the reason the refusal is
accepted:

```json
{
  "schema_version": 1,
  "cases": [
    {"id": "ben-...", "reason": "why this refusal is accepted"}
  ]
}
```

- `TestHeldOutLegitCasesMatchRefusedList` walks every legitimate case of
  every set through the engine. A refused case outside the list fails the
  test, naming the set, the case and the matched rules; a listed case that
  is allowed now fails too, so the list only gets shorter. An attack that is
  no longer blocked still fails the pack walker or the set's own mechanism
  test, as before.
- Extending the list needs a reason for every entry, and the pull request
  shows it. A new legitimate case that is known to be refused may be added
  the same way. Remove an entry only when its case is allowed now; never
  remove one to hide a refusal.
- A set with no refused legitimate case has no `refused-legit.json`. When
  the last entry of a set is removed, delete the file.
