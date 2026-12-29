---
category: Changed
title: Remaining dashboard confirmations use the in-system dialog
---
- **One confirm dialog for the whole console.** Deleting a policy, rule, saved search, rule source, identity provider, Cloudflare credential, application or certificate, revoking sessions, activating blocking, saving a new or over-budget managed-signature configuration, making an emergency rule permanent, and stopping an emergency rule or temporary block now open the dashboard dialog instead of a browser pop-up.
- **It names the action and the target.** Each dialog states what happens and to which policy, rule, source, application or credential, and its action button names the step, such as Delete policy or Remove source. Focus starts on Cancel, Escape cancels, and focus returns to the control that opened the dialog.
- **No browser pop-ups remain.** `tests/dashboard-dialogs_test.py`, run by `go test ./...` through `tests/dashboard_dialogs_test.go`, fails if `confirm()`, `alert()` or `prompt()` reappears under `web/src`.
- **Browser suites follow the dialog.** The affected suites click the in-system confirmation and fail on any native browser dialog.
