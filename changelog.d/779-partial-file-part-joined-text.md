---
category: Security
title: Joined element text of multipart file parts is inspected in bodies cut by the limit
---

- **Partial file parts keep their prefix in the inspection.** With `body_limit_action: process_partial`, a multipart file part whose read the body limit cuts inside its content or its terminating boundary has the bytes inside the inspected prefix inspected for their joined element text — the same prefix a tolerant multipart reader hands the application — matching how every other partial body value keeps its available prefix: a cut multipart form field, a cut urlencoded field and a cut standard XML-media-type body are all inspected on their prefix. With the default `reject` action an oversized body continues to be refused fail-closed.
- **Evidence.** Both cut layouts — the limit ending inside the part's content and inside its terminating boundary — block through the joined-text chain with `FILES:<part name>` decoded evidence, and a benign document in a cut file part keeps passing, in the engine package tests added with this change.
- **Upgrade note.** No configuration change is needed. The behaviour applies to policies that choose `process_partial`; default policies are unchanged.
