---
category: Security
title: XML document text values are inspected whatever the waiver decided
---
- **The `xml_document_confirmation` setting decides only the markup-weight waiver.** The element text, comment text and non-namespace attribute values of every request argument that is one complete, well-formed XML document within the bounds are collected and inspected on their own whatever the threshold decision and the setting decided — with `off`, a document still scores exactly as CRS scores it and nothing is confirmed, but its values are inspected the same way as with `on`.
- **Upgrade note.** Policies with `xml_document_confirmation: off` inspect the text values of XML document arguments now; operators may see new refusals from those policies.
