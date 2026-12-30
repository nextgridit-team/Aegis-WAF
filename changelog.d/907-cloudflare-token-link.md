---
category: Changed
title: Cloudflare connection opens Cloudflare's token form pre-filled
---

- **Pre-filled token link.** The Cloudflare connection's create-token link opens Cloudflare's API token form with the token name `Aegis` and the permissions Cloudflare's template link accepts selected: Zone Read, DNS Read and Zone Settings Edit. Zone WAF Edit and Account Filter Lists Edit have no template key and stay for the owner to add; the required-permissions table on the page marks every row Pre-filled or Add by hand, and the page and guide say to choose the account and zones in the form because it starts on all accounts and all zones.
- **Why a token rather than Cloudflare sign-in.** The connection guide and the built-in help topic state that Cloudflare's OAuth flow returns only to an address registered with the client, so a self-hosted install at its own address would need a central relay service between it and Cloudflare, against Aegis making no outbound connection except to the services you configure. The API token stays.
- **API and MCP.** `GET /api/cloudflare` and `POST /api/cloudflare/test` return the pre-filled link in `create_token_url`, and each `required_permissions` entry carries `prefilled`.
