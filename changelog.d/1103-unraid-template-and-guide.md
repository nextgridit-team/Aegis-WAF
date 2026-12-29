---
category: Added
title: Unraid template and guide
---
- **Unraid Community Apps template.** `deploy/unraid/aegis-waf.xml` is ready for the template repository: the `stable` image, HTTPS WebUI on container port 9090, `/config` in appdata, user 99:100, read-only root, no added capabilities, default host ports 1880/18443/9090, PostgreSQL 18 settings and native management HTTPS from first start. The guide says plainly that nobody has tested it on a real Unraid server yet.
- **Plain-language guide.** `docs/unraid.md` covers installing PostgreSQL 18 and Aegis, first sign-in with the generated setup code, the first application, router port forwarding, updates, backups and removal.
- **Checks.** A static test validates the template XML and that every template setting exists in Aegis; a Docker test starts the template's container options with an empty PostgreSQL 18 database and covers first start, sign-in, restart and stored data after a new container.
