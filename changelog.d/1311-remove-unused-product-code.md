---
category: Changed
title: Remove helpers and test-only wrappers the product no longer uses
---
- **Unused code removed.** Thirty-one functions and types that the product no longer calls are gone: five helpers with no callers, eighteen test-only wrappers whose tests now call the production functions they wrapped, three test fixtures moved into test files, and five open items resolved as decided on the issue.
- **Tests now exercise production code.** Tests for request validation, protection, policy actions, sentence and placeholder confirmation, tag parentheses, JSON document feeding, evidence capture, proxies and rule-set metadata call the live production path directly. A threshold test through the real path confirms the inbound threshold still applies with OData, domain and image confirmation enabled.
- **No request behaviour changed.** No accepted or refused request changes, and no test expectation was relaxed.
