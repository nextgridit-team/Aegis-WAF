---
category: Changed
title: Investigation history reads are split into named steps
---
- **Investigation history reads are split into named steps.** The filtered access-log listing, its bounded CSV and JSON export, and the administrative audit listing now run one named step per stage (query parsing, the shared WHERE builder, page trimming and cursor placement, response write, export row scanning and CSV cell formatting) instead of long functions. Behavior, refusal messages, SQL predicates, response shapes and exported cells are unchanged.
- **Evidence.** Measured with the strict profile and reporting caps disabled: at base `7fab19d7` the whole repository reported 1,299 findings and `internal/app/investigation.go` carried 9 (cyclop 5, funlen 4); at the commit carrying this change the whole repository reports 1,290 and that file carries 0, with no other file's findings changed. New unit tests pin the parsed filters, refusal order, WHERE predicates and parameter numbering, export request parsing, and CSV cell formatting.
