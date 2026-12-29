## Additional resources

- [Policies and application assignments](../policies.md).
- [Managed signature sets](../managed-signatures.md): `GET /api/signature-sets`, `GET /api/signature-sets/catalogue`, `GET /api/signature-sets/{id}/rules` for static inventory, and `POST /api/signature-sets` with the catalogue set ID.
  The rules route also accepts the derived `<set>+pack:<digest>` identifier an access row records: it returns the combined inventory while that pack revision is loaded, and the curated inventory with `managed_pack_metadata: "unavailable"` for an older revision.
- [Rule feeds](../rule-feeds.md), [dashboard and protection](../dashboard.md), [headers and CIDRs](../headers-and-cidrs.md), and [AI provider configuration](../ai-provider.md).

This is a starting reference, not a generated complete API schema.
Site writes also support the documented protection/header settings.
Read each feature's API and limits before automating it.

