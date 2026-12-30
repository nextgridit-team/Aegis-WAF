## Address objects and groups

- `GET/POST /address-objects`, `PUT/DELETE /address-objects/{id}`: `name`, `description`, one `value` (IP, CIDR or IPv4 dotted subnet), optional `is_local` boolean (new objects default false; omitted on PUT preserves the flag).
  Groups use `GET/POST /address-groups`, `PUT/DELETE /address-groups/{id}` with `name`, `description`, `object_ids`.
  Selection fields are `{object_ids:[],group_ids:[]}`.
  Hosts accept `trusted_addresses`, `flood_exempt_addresses`, `bot_exempt_addresses` inside protection; policy `network_access` accepts `block_addresses`, `allow_addresses` alongside literal CIDRs.
  Referenced deletion/conflicting edits return 409.
- `POST /address-objects/import`: bulk-create address objects and numbered groups in one transaction; payload `{name, addresses, dry_run}`.
  `name` (1–116 bytes) is the base name for numbered groups (`<name> 1`, `<name> 2`, …); each group holds at most 128 members.
  `addresses` holds 1–1,024 entries, each validated with the single-object address rules; every invalid entry is listed in `problems` with its `addresses[i]` field and reason, and the whole call creates nothing.
  Duplicates are removed in order, existing objects are reused by value, and new objects take their normalized value as name with ` (2)`, ` (3)` appended when another object already holds that name.
  Existing groups are never changed: a generated group name that already exists with the same members is reused, and one with different members refuses the call with 409.
  `dry_run: true` returns the same `objects` and `groups` plan with `objects_created`, `objects_reused`, `groups_created`, `groups_reused`, `entries`, `unique` and `duplicates` without writing; an apply answers the created ids.
  The 1,024-object and 128-group inventory limits still apply and an import that would exceed either is refused with `too_many`.
  Creating objects and groups changes no protection; attaching a group to an application or policy keeps its own permission and simulation.
  See [address semantics](../address-objects.md).
