---
category: Security
title: Joined element text of XML documents with entity references is inspected
---

- **The text an application joins from an XML document that carries entity references is inspected.** An argument value that is an XML document contributes the joined text of each element to the decode engine's detectors. A document whose entity references reach beyond the XML 1.0 set now contributes its joined text as well: the reader decodes such a reference the way a lenient DOM reader does, so the text an application joins from the document reaches the CRS attack detectors like any other derived value. A read that produced no joined text keeps its previous handling. The evidence is unchanged: a match adds the field and the `xml_joined_text` chain to the `decoded` list.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones, and follows the `decode_inspection` switch: setting it to `off` restores the previous behavior for a policy. A request whose joined element text trips a detector the raw value did not is now blocked too; to scope it, add a parameter-scoped exclusion (it covers the joined text of that parameter).
