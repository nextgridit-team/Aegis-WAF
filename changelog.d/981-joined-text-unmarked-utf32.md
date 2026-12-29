---
category: Security
title: The joined-text inspection reads UTF-32 documents without a byte-order mark
---
- **The text an application joins from an XML document is now read from more document encodings.** The joined-element-text inspection reads a request value the way a DOM reader does, and a reader that knows the encoding sees past the white space the XML prolog allows before the root element: a UTF-32 document written without a byte-order mark is transcoded in both byte orders, the prolog white space included, before the walk derives its joined element text — in every position the walk covers. The tight-join rule, the nesting bound and the root-join carry-over of the walk apply unchanged.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones, and follows the `decode_inspection` switch together with the walk it extends. A request whose joined element text trips a detector the raw value did not is now blocked too.
