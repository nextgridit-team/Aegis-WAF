---
category: Changed
title: Management API documentation keeps one sentence per line
---
- **No more collisions on the management API text.** The files under `docs/management-api/` and `docs/agent-access.md` now hold one sentence per line, so two changes to different sentences in the same section no longer conflict; list items keep their marker on the first line and continue on indented lines, while table rows and code blocks stay on one line each. The rendered text is unchanged, and a sentence longer than 600 characters wraps at a clause boundary.
- **The served contract is unchanged.** The `get_management_contract` tool joins the wrapped lines again, so agents read the same contract text as before.
- **A documentation check refuses long prose lines.** `make docs-check` (`scripts/check-docs.py`) reports any line over 600 characters in these files outside table rows and code blocks, so a section cannot grow back into a single line.
- **Upgrade note.** No operator action and no behaviour change; the management contract text agents read is the same.
