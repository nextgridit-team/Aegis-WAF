---
category: Added
title: Measure false alarms with real applications in the browser
---

- **Real applications drive the false-alarm measurement.** `tests/real_applications.py` starts WordPress, Nextcloud, Gitea, Vaultwarden, Grafana, Home Assistant, Paperless-ngx and Jellyfin one after another in throwaway containers on a closed-off network, first directly and then behind Aegis with the default policy, while a real browser does everyday tasks. Every refused or watch-mode request is reported as a false alarm with the application, action, rule and matched request part, grouped by cause; a fault of the application itself is not counted.
- **Recorded requests stay measured.** The recorded false-alarm requests are saved without credentials in `tests/efficacy/legit/real-applications.json`, which the efficacy harness measures together with the synthetic legitimate corpus.
- **Guide table.** The development guide lists each application, the tasks it tested, its false alarms and any setting the run needed.
