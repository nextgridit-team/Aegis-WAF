---
category: Fixed
title: The Cloudflare connection suggestion respects an existing connection
---
- **No stale advice.** An application behind Cloudflare that is already selected into the configured Cloudflare edge connection is no longer told to turn on the Cloudflare connection: its address suggestion asks only for the Cloudflare block rule and says the application is already selected into the connection. An application not yet selected into a connection keeps the full suggestion, including the offer to turn the connection on.
