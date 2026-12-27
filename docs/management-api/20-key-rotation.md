## Key rotation

`GET /key-rotation` requires an authenticated administrator and reports sealed-material encryption-key rotation state: `primary_key_id` (the only key that seals new material), `previous_key_ids` (the read-only ring configured through `ENCRYPTION_KEY_PREVIOUS`), `active` (a drain cycle is running), `resealed_total` (cumulative rows moved onto the primary key), `rows_remaining` per table (rows still sealed by ring keys), `unknown_key_ids` per table (rows referencing key identifiers no configured key can open) and `last_error` from the worker.
The route is read-only; rotation is driven by deployment configuration, not by API mutation.

Entries in `unknown_key_ids` are the refused old-key removal made visible: initialization fails while they exist, and the deployment stays unready until the key returns to `ENCRYPTION_KEY_PREVIOUS` or the rows are deleted.
Rows remaining on ring keys stay readable and re-seal automatically in bounded background batches; restarts and mid-rotation database restores resume from whatever is stored.
See [the rotation runbook](../deployment.md#encryption-key-rotation).
