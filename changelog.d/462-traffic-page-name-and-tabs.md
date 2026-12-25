---
category: Changed
title: the Traffic page carries the Traffic name and no Rules tabs
---

- **The Traffic page no longer renders the Rules workspace tabs.** Signatures, Rule feeds and Signature sets were shown with Signatures marked as current although none of them was the open page; the three Rules pages keep their tabs. A new browser fixture suite (`tests/traffic-page-ui.cjs`, CI suite `traffic-page`) covers both the missing tabs on Traffic and the Rules pages keeping theirs.
- **Sidebar, breadcrumb, heading and page title now all say "Traffic".** The heading read "Traffic evidence" while the rest of the shell said "Traffic". The evidence table keeps its descriptive region label.
