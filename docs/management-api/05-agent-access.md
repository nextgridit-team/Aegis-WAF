## Agent access and keys

- `GET/PUT /agent-access`: `{enabled:false|true}`. `GET /agent-keys` returns metadata only. `POST /agent-keys`: `{name,scopes:["read"],allowed_addresses:{object_ids:[],group_ids:[]},expires_in_days:90}` returns 201 with a one-time `api_key`. `DELETE /agent-keys/{id}` revokes. Creation requires nonempty valid source selection. Dashboard APIs require administrator session and CSRF.
- `/mcp` on management uses separate bearer authentication, source checks and tool permissions, not dashboard sessions. See [transport, tools and limits](../agent-access.md).
