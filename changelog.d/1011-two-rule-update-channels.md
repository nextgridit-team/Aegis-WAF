---
category: Fixed
title: Keep a signed rule update channel that v1.0 installations can read
---
- **Two official community rule channels.** `rules/community/release.json` and its package now stay the published channel for signed schema-3 and schema-4 releases, which v1.0 installations read. Main builds, embeds and checks its schema-5 release separately as `rules/community/release-v5.json` and `community-rules-v5.zip`, so a rebuild or rule merge no longer overwrites the format v1.0 clients require.
- **Newer clients use the schema-5 address.** Startup moves an existing official subscription from the legacy manifest or the former release address to the schema-5 descriptor while keeping its identity, administrator name and policy selections; a deleted subscription stays deleted. Each official address accepts only its own descriptor schema and both require a valid release signature.
- **Release publishing follows the schema.** The release workflow signs the package and descriptor into the channel matching the release's descriptor schema on its release branch: schema 4 to the old channel, schema 5 to the new one. A candidate changes no channel. The community rule check refuses a change that replaces a published channel descriptor with an unsigned one or a schema the channel does not serve.
