---
category: Changed
title: CSV and TSV request bodies inspected, not refused
---

- **CSV and TSV imports no longer block as false positives.** CRS does not list `text/csv` or `text/tab-separated-values` among allowed request content types, so 920420 refused every such import. With no matching body processor, Coraza also parsed the file as urlencoded, turning its lines into one argument name with line breaks that 921150 scored as header injection, while the cells were never inspected as values. An engine rule now accepts both media types and selects an Aegis body processor that exposes the document as one POST argument, `text_document`, so SQLi, XSS, command injection, traversal and the other CRS argument detectors inspect every cell. One argument rather than one per record keeps routine imports of thousands of lines within the argument limit. Content-Type parameters outside CRS's list (such as RFC 4180's `header=present`) are still refused by 920470, as before.
- **Cost.** The same as sending the file as one form field, which the baseline already accepts: about 0.25 MB/s of body per request on the reference benchmark (a 64 KiB import about 0.25 s). The policy's body limit bounds it.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. To restore the previous behavior for a policy, set `managed_signatures.text_media_types` to `off`.
