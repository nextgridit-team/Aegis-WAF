---
category: Fixed
title: Honeypot form-field removal reads more form-body spellings and scores unrewritten submissions
---
- **Continuation lines in multipart part headers are now read like unfolded headers.** A part whose Content-Disposition is written over several lines has its field recognized and removed exactly like a single-line header, and the remaining parts keep their bytes.
- **A form body the rewriter must leave untouched still records the signal when it visibly carries a filled field.** A urlencoded pair or a form-data part name that shows the installation's field with a value records `honeypot_field` without rewriting the body; an unfilled field in the same situation records nothing. The 1 MiB form-body bound for field removal stands and is now recorded beside the option; larger form bodies pass through unmodified.
- **Evidence.** New tests pin continuation-header removal at the reader and through the full request path, byte-for-byte pass-through with the signal for oversized and unterminated form bodies, and no signal for unfilled or unrelated bodies in the same shapes.
