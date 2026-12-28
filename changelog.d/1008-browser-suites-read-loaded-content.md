---
category: Fixed
title: Browser suites wait for loaded content before reading it
---
- **The Policies page keeps rule-set-watch edits made while a background poll response is in flight.** The page now captures the watch form after its policy and section fetches complete, with no await between the capture and the re-render, so a slow poll response can no longer overwrite what the operator typed. The rule-set-watch suite holds a poll's policy response and then a section response while editing the form, replacing its fixed pause with a wait for the re-rendered values.
- **Other browser suites wait for the expected content after navigation and saves.** The applications suite waits for the destination list, declarations or failure text after navigating, and for the first list row before screenshots and image counts; the certificate renewal suite waits for the refreshed certificate list before reading or reopening its dialog; the investigation suite waits for the filtered access-log response before checking the query reached the API; and the full browser suite waits for the verified CAPTCHA page text before asserting it.
