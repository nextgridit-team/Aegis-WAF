---
category: Fixed
title: URL paths ending in a Unix command name no longer count as command execution
---

- **Plain application routes pass when a stored v4.30.0 signature set reads rule 932260 on the request path.** Stored v4.30.0 sets keep 932260's `REQUEST_FILENAME` target, while CRS v4.32.0 removed it so new installs no longer refuse these routes. Prose confirmation now leaves out the weight of 932260 on `REQUEST_FILENAME` only when the matched value is the raw request path without its query and that path is a plain absolute path: 2 to 64 non-empty segments, at most 2048 bytes, ASCII letters, digits and `._~:@-` with single `/` separators, and no `.` or `..` segment.
- **Look-alikes still block.** A percent-encoded segment, duplicated or trailing slash, dot segment, shell sign, quote, control character, non-ASCII byte, a path past a bound, a command name in an argument value (`{"command":"whoami"}`), a `path.<n>` segment, and matches of any other rule keep their weight.
- **Evidence.** Rule 932260 stays in the rule IDs and is listed in `prose_waived_rule_ids` with the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures. Setting it to `off` restores the previous behavior together with the rest of prose confirmation. On the bundled v4.32.0 set the confirmation is inert because 932260 no longer targets `REQUEST_FILENAME`.
