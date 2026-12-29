---
category: Fixed
title: Browser suites wait for loaded tables before counting them
---
- **The contextual help suite waits for the Traffic column header before counting it.** It also moves through the neighbouring group tab instead of clicking the tab of the already-open page, because that second click repeated the same address and started another shell refresh that cleared the view while the assertions read it. The count of one Application column and its proxy-host help trigger are unchanged.
- **Other browser suites wait for the element or state they read after navigation.** The certificate renewal suite waits for the uploaded-certificate dialog content before counting its controls; the feed suite waits for the add-source dialog; the investigation suite waits for the filtered request response and the export link before reading the link; the saved-searches suite waits for the cleared filters before applying a saved search; the sidebar route suite waits for loading placeholders on the destination page; the status-colours suite waits for the rule status cells; and the full browser suite waits for the destination heading, dialog or loading state after the affected navigations.
