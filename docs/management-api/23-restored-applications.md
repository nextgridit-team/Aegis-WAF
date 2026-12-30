## Restored applications in recovery

An application restored from a configuration bundle without a security dependency is saved disabled with a recovery-pending state and serves no application traffic on HTTP or HTTPS.
Security dependencies are the certificate private key it references (a restored certificate row carries no sealed key) and the access gate it relied on (`access_required` in the bundle, missing until an enabled identity provider and enabled application access are configured here).
Version 3 bundles carry the application's open-path sign-in exceptions (`access_exceptions`). An import applies them only when the bundle says the source required access and this deployment already has an enabled gate for the application; an application with no gate yet stays disabled in recovery, and a source application that was public never widens the target's gate. An exception for the root path `/` or another invalid entry fails the import, so a restore cannot make an application more open than its bundle described.

- `GET /sites` carries two read-only site fields: `recovery_pending` (boolean) and `recovery_dependencies` (`[{kind,detail,action}]`).
  Kinds are `certificate_key` and `access_gate`; `detail` names what is missing and `action` says how to restore it.
  Both fields are read-only: a site write that supplies `recovery_pending: true` or a non-empty `recovery_dependencies` is rejected with 400.
- `POST /config-import` (`bundle`, `dry_run`) reports the same checklist per application under `recovery: [{site, missing: [{kind,detail,action}]}]` in both the dry run and the apply result.
  An application with no missing dependency is absent from the list.
- `PUT /sites/{id}` with `enabled:true` returns 409 while any dependency is pending, naming the missing kinds.
  Restoring a dependency clears it: a certificate save that seals the private key clears `certificate_key`; saving an enabled application-access gate with an enabled provider clears `access_gate`.
  Removing the certificate from the application does not clear `certificate_key`: attach a certificate with a sealed key or waive the dependency.
  When nothing remains pending, the application enables normally.
- `POST /sites/{id}/recovery/waive` with `{reason, kinds}` is the separate, explicit action to serve without a missing item.
  `reason` is one line of 1–500 characters; `kinds` names one or more currently pending dependencies (`certificate_key`, `access_gate`), each once.
  Unknown or non-pending kinds return 400; a site with nothing pending returns 409; a missing site returns 404.
  Each waived kind is audited as `site.recovery_waived` with the administrator as actor and `<site id> kind=<kind> reason=<reason>` as the resource.
  When nothing remains pending the response is `{site_id, waived, enabled, recovery_pending:false, missing:[]}`: `enabled` is true when the bundle exported the application enabled, and an application exported disabled stays disabled.
  Otherwise it stays disabled with the remainder in `missing`.
  Waiving `certificate_key` for a certificate without a key also turns off `redirect_https`, so plain HTTP serves instead of redirecting into a handshake that cannot complete.
  Requires an administrator session; the route is not in the MCP operation catalog.

A complete PostgreSQL restore with the original encryption key carries private keys and access settings, so applications load enabled with nothing pending.
See [Restored applications in recovery](../deployment.md#restored-applications-in-recovery).
