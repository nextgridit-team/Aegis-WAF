---
category: Added
title: Portainer template and guide
---
- **Portainer stack template.** `portainer-template.json` is ready for Portainer and the community template list: a compose stack with the `latest` image, PostgreSQL 18, a required database password, optional HTTP/HTTPS/dashboard ports, named volumes for `/config` and the database, native management HTTPS from first start and the `compose.yaml` isolation settings. The template holds no password or key; Aegis creates its key and setup code in `/config`.
- **Plain-language guide.** `docs/portainer.md` covers adding the template list, installing, reading the setup code in Portainer, first sign-in, the first application, updates with finished-release tags, backups and removal.
- **Image `/config` directory and checks.** The image creates `/config` owned by its runtime user so a Docker named volume starts writable. A static test validates the template fields and compares its stack file with `compose.yaml` in image, container ports and settings.
