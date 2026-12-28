---
category: Security
title: Element text spelled with XML references is inspected for every request value
---
- **The joined-text walk of request values also contributes the element text runs and attribute values a value spells with an XML character or named reference, and every text run of a multipart file part's document.** A DOM reader decodes such a reference, so the text it sees is not a spelling the raw value carries; the decode engine's detectors now inspect that text in every value the walk reads — an argument (including one value beside a second plain value of the same field, and a value past the document reader's size bound), a header value, a path segment, a Base64-unwrapped value and a multipart file part — under the same envelope, bounds and decode-inspection switch the walk already follows, with the same `xml_joined_text` evidence chain.
- **Upgrade note.** Policies with `decode_inspection: on` (the default) inspect these values now; operators may see new refusals from those policies. With `decode_inspection: off` nothing changes.
