---
category: Added
title: Guide and real-Authentik check for putting applications behind an Authentik login
---
- **Authentik login guide.** [Put applications behind an Authentik login](../docs/authentik.md) gives exact steps for an application with its own OpenID Connect login and for an application behind an Authentik proxy outpost, including sign-out and the messages the common failures show.
- **Real-Authentik nightly check.** `tests/authentik-login.py` starts the official Authentik 2026.11.1 server, worker and proxy outpost images on a private internal Docker network with synthetic accounts and secrets. It proves for both setups that anonymous access reaches nothing, one sign-in works, a user outside the group is refused, sign-out ends access, and forged identity headers never reach the application, then removes its containers, networks and volumes. The nightly workflow runs it; it is not a required check because the images are large.
