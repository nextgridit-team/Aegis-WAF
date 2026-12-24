---
category: Added
title: The detection pack catches download commands and tag-split event handlers in values no parser decodes
---

- **New pack rules 600110 (class `shell-commands`) and 600120 (class `modern-xss`), each in its own file.** 600110 scores a download tool (`wget`, `curl`, `fetch`, `aria2c`, `lwp-download`, `tftp`) right after a shell separator or substitution, fetching a URL. 600120 scores an `on…` event-handler attribute whose name is split by an inserted tag, followed by a call. CRS already scores the plain forms in query and form values; the pack rules also see them when the value reaches the engine percent-encoded in a placement no parser decodes, such as a multipart form part. Prose naming the tools, documentation with a separator after the command, and markup with a closing tag after "on" do not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A multipart field that carries shell sessions or raw HTML snippets of this kind can now score. Exclude rule 600110 or 600120, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.
