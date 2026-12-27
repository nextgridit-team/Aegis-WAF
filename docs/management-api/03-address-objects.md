## Address objects and groups

- `GET/POST /address-objects`, `PUT/DELETE /address-objects/{id}`: `name`, `description`, one `value` (IP, CIDR or IPv4 dotted subnet), optional `is_local` boolean (new objects default false; omitted on PUT preserves the flag).
  Groups use `GET/POST /address-groups`, `PUT/DELETE /address-groups/{id}` with `name`, `description`, `object_ids`.
  Selection fields are `{object_ids:[],group_ids:[]}`.
  Hosts accept `trusted_addresses`, `flood_exempt_addresses`, `bot_exempt_addresses` inside protection; policy `network_access` accepts `block_addresses`, `allow_addresses` alongside literal CIDRs.
  Referenced deletion/conflicting edits return 409.
  See [address semantics](../address-objects.md).
