---
category: Added
title: The detection pack's call, apply and bind sink rules inspect XML and SOAP bodies
---

- **Pack rules 600090–600092 (class `modern-xss`) now also read XML element text and attribute values.** A body under `text/xml`, `application/xml`, `application/soap+xml` or a `+xml` type is parsed by the XML body processor, so its text reached neither `ARGS` nor `REQUEST_BODY`, and a sink such as `alert.call(null,1)` inside a SOAP element was not scored. The rules now add the `XML:/*` (element text, CDATA included) and `XML://@*` (attribute values) targets; the patterns are unchanged.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get this change with the next community feed release. An XML API that carries JavaScript calling these functions through `call`, `apply` or `bind` in element text or attributes can now score; exclude rules 600090–600092 for that path if so.
