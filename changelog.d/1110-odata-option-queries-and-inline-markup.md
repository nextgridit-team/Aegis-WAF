---
category: Fixed
title: OData option queries and inline markup word matches are no longer refused
---
- **OData queries with nested options in `$expand` are forwarded.** A query made only of OData options whose values the strict option grammar accepts is no longer refused as an unparseable query because the semicolons separating nested `$expand` options make Go's `url.ParseQuery` reject it. Inspection confirms the options and the query reaches the upstream verbatim (#1110).
- **Command words do not reach tag names through inline markup.** The restored CRS v4.32.0 word continuation for the Unix command rules no longer crosses markup angle brackets, so a word such as `uptime` in joined XML element text no longer lets rule 932235 read a later tag name as a command; the recorded starter-word command attacks stay blocked (#1110).
