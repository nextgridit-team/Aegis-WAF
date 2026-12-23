## Application field declarations

Applications declare the request fields that carry rich text from markdown or HTML editors (#301). A declaration is application state, not policy state: one application's editor fields no longer widen another application that shares the same policy, and applications with different declarations keep sharing one engine because waivers are computed per request.

| Operation                                     | MCP scope | Input / result                                                       |
| --------------------------------------------- | --------- | -------------------------------------------------------------------- |
| `GET /api/application-declarations`           | Read      | Every application: `{site_id,name,revision,declarations}`            |
| `GET /api/application-declarations/{id}`     | Read      | One application: `{site_id,revision,declarations}`; 404 if no site    |
| `PUT /api/application-declarations/{id}`     | Enforce   | `{declarations:[…],revision:n}`; replaces the set and bumps revision |

`declarations` is a JSON array of at most 64 entries, each `{path_prefix, location, field_name, content_type}`:

- `path_prefix` — URL path prefix the declaration applies under (longest match wins; `""` covers the whole application), at most 1024 bytes.
- `location` — where the field is read from: `form` (multipart and urlencoded bodies), `query` (query string), or `json` (JSON body, nesting by dotted name: `post.content` matches `{"post":{"content":…}}`).
- `field_name` — the argument name, at most 256 bytes.
- `content_type` — `rich-text` (currently the only supported content type).

The set is stored canonically sorted and de-duplicated. `PUT` requires the current `revision` and returns 409 on a mismatch; every save is audited as `application_declarations.saved`.

Effect: on a declared field only, the weight of the libinjection XSS detector (941100) and the HTML-tag and code-block rules (941160, 932235, 932370) is not counted toward the threshold — the waived hits stay in the rule IDs, are listed in `rich_text_waived_rule_ids` and add the `rich_text_waived` signal — while script tags, event handlers, URL schemes and every other family still count on those fields.

The assigned policy decides whether declarations are honoured: `managed_signatures.declarations` (`on`, default, or `off`) turns them off for that policy, and `managed_signatures.declaration_content_types` (an allowlist, empty for all honoured) intersects per content type. In stacked policies `off` in any of them applies. A policy save that still carries the old `managed_signatures.rich_text_fields` key is refused with a pointer to this route; schema version 38 migrates existing entries (a plain argument name becomes both a `form` and a `query` declaration, a `json.`-prefixed name becomes one `json` declaration) and strips them from the policy.

```json
{
  "declarations": [
    { "path_prefix": "/kb/articles", "location": "form", "field_name": "body", "content_type": "rich-text" },
    { "path_prefix": "/api", "location": "json", "field_name": "post.content", "content_type": "rich-text" }
  ],
  "revision": 3
}
```
