---
category: Changed
title: Request details and the policy editor are routed, deep-linkable pages
---
- **Routed investigation and editing.** Request details open at `#requests/{id}` and the policy editor at `#policies/{id}/edit` (new policies at `#policies/new`) in the document flow instead of modals. A reload keeps the page, the browser back button and **Back** / **Cancel** return to the originating list, and focus moves into the view and back to the control that opened it.
- **Seeded exception drafts stay across reload.** Choosing **Draft exception** from a request navigates to the policy editor with the draft carried in browser history state, not in the URL; the seeded draft is restored on reload.
- **Modals remain for quick confirmations.** History, rule-set review, policy choosers and other short forms keep their dialogs and existing `data-action` contracts.
- **Browser coverage.** The investigation, policy editor and applications suites cover the routed flows, deep links, reloads, seeded drafts, back navigation and focus return.
