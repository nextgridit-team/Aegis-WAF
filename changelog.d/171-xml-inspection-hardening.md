---
category: Changed
title: XML inspection hardening: PUBLIC-DTD strict option and tokenizer-error fallback
---

- **A strict option refuses PUBLIC no-subset DOCTYPEs that carry a system literal.** A PUBLIC DOCTYPE without an internal subset is recorded as `xml_public_dtd` and allowed by default — but the system literal is what a resolving parser fetches, indistinguishable from SYSTEM in effect, so a `file:///etc/passwd` literal rides a benign-looking plist DOCTYPE. The new `managed_signatures.xml_inspection_strict` option (`off`, default, or `on`) refuses such DOCTYPEs like SYSTEM; PUBLIC DOCTYPEs without a system literal keep the `xml_public_dtd` record and pass in both modes, preserving plist and legacy-XHTML compatibility.
- **The tokenizer-error fallback no longer misses DOCTYPEs.** When the XML tokenizer errors, the fallback checked only for `<!ENTITY` — a SYSTEM or PUBLIC DOCTYPE in the bytes after a malformed prolog was missed. The fallback now also scans the remaining bytes for DOCTYPE declarations and classifies them with the same rules (the strict option included); the existing `<!ENTITY` fallback behavior is unchanged.
- **Docs.** The XML inspection latency claim is reworded to the measured range (~+11–21% relative, ~20–35 µs absolute on the in-process inspection benchmark), and one sentence notes that non-UTF-8/16 encodings (EBCDIC, UTF-32) are opaque to the layer, mitigated by the unparseable-body denial unless that rule is excluded.
