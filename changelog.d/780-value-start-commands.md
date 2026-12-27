---
category: Security
title: The detection pack scores commands at the start of a request value
---

- **New pack rules 600190–600192 (class `value-start-commands`).** A command word at the start of a request value — a cookie, form, query, JSON or XML value, or the start of the body — scores when an argument only a command has follows: 600190 covers `curl`, `wget`, `fetch`, `aria2c`, `lwp-download` and `tftp` with up to six options and a URL with a scheme; 600191 covers `bash`, `zsh`, `dash`, `ksh`, `csh`, `sh`, `ash`, `fish` and `rm` with a run or removal option (`-c`, `-r`, `-f`, `--recursive`, `--force`); 600192 covers `nc` with a host name or address and a port, also behind a shell separator or substitution like the pack's other command rules. Prose keeps its sentence before the command word ("a curl of smoke", "Touch wood") or its plain words after it, and a command word followed only by plain words ("node pwn now") reads the same as a title and stays uncovered — the limit is recorded in Current limitations (docs/limitations.md).
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A field where users paste command examples can now score. Exclude the rule IDs, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.
