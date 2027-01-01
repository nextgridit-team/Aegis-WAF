## Application field declarations

Applications declare the request fields whose content type the operator knows, so the matching signature families can be set aside on those fields (#301, #230).
A declaration is application state, not policy state: one application's declared fields no longer widen another application that shares the same policy, and applications with different declarations keep sharing one engine because waivers are computed per request.

| Operation                                     | MCP scope | Input / result                                                       |
| --------------------------------------------- | --------- | -------------------------------------------------------------------- |
| `GET /api/application-declarations`           | Read      | Every application: `{site_id,name,revision,declarations}`            |
| `GET /api/application-declarations/{id}`     | Read      | One application: `{site_id,revision,declarations}`; 404 if no site    |
| `PUT /api/application-declarations/{id}`     | Enforce   | `{declarations:[…],revision:n}`; replaces the set and bumps revision |

`declarations` is a JSON array of at most 32 entries, each `{path_prefix, location, field_name, content_type}`:

- `path_prefix` — URL path prefix the declaration applies under, starting with `/` and at most 1024 bytes; `"/"` covers the whole application.
- `location` — where the field is read from: `form` (multipart and urlencoded bodies), `query` (query string), or `json` (JSON body, nesting by dotted name: `post.content` matches `{"post":{"content":…}}`).
- `field_name` — the argument name: 1–64 letters, digits, dots, underscores or hyphens.
- `content_type` — one of the fixed content types below.
  An unknown content type is refused with 400; a declaration stored or built with an unknown content type or location waives nothing (fail closed).
- `import_hosts` — only with `theme-css`: the hostnames (letters, digits, dots and hyphens, at most 16, lower-cased) whose stylesheets the field's remote `@import` may load; see below.
  Any other content type refuses the key.

The content types and the rule families each one waives are fixed in code, documented here and tested; operators cannot edit the mapping.
Every other rule still counts on a declared field, and all rules count on undeclared fields and paths.

| `content_type` | Rule families whose weight is not counted | Notes |
| --- | --- | --- |
| `rich-text` | 941100, 941160, 932235, 932370 | The original #207 waiver set, unchanged: libinjection's XSS detector, HTML-tag and code-block rules. Script tags, event handlers, URL schemes and every other rule still count. |
| `markdown` | CRS 930 and 932, plus 941100 and 941160 | Fenced code blocks (CRS 930/932) and inline HTML handled as rich-text. Script tags, event handlers and URL schemes still count. |
| `shell` | CRS 930 and 932 (file access and command injection) | For posts, tickets and snippets that show shell commands. |
| `sql` | CRS 942 (SQL injection) | For query consoles, snippets and pasted queries. |
| `code` | CRS 930 and 932 (file access and command injection) | General source code. XSS (941) is never waived by this content type; use `rich-text` for inline HTML. |
| `theme-css` | none of its own | A theme custom CSS field. The stylesheet confirmation of prose confirmation reads this declaration: its weight for rule 941170 is left out only when the value is a plain stylesheet whose `@import` targets are relative (same-origin) or name a host in `import_hosts`. Nothing else about the value is waived, and the same grammar as before applies. |

The set is stored canonically sorted and de-duplicated.
`PUT` requires the current `revision` and returns 409 on a mismatch; every save is audited as `application_declarations.saved` and follows the application-scope rules for administrators and agent keys.
Every save replaces the whole set, and the read-back returns the set canonically sorted and de-duplicated with the bumped revision.
Through MCP, `PUT /api/application-declarations/{id}` is a guarded mutation: `management_operation` requires a fresh `simulate_rule_impact` receipt for the exact input, and a key holding `propose` can stage the same operation with `propose_change`.
A `tighten_only` key cannot save declarations because a declaration waives rule weight and loosens protection; the route is outside its write allowlist and answers 403 with code `tighten_only_refused`.
A caller with an `application_scope` reads and writes only applications inside its scope: the workspace-wide `GET /api/application-declarations` list is refused with code `out_of_scope`, and a per-application route outside the scope answers 403.
There is no history or rollback route for declarations: keep the read copy of the set and its revision to restore it with a save at the current revision.

Effect: on a declared field only, the weight of the rules in its content type's mapping is not counted toward the inbound threshold.
A declaration covers its own `location` only: a match is left out when every location in the request that carries the named field is covered by a declaration whose content type waives the matched rule, and a name that also occurs in an undeclared location keeps its weight.
Several values under one name in a declared location are waived as before, and a `json` declaration applies only when the body was parsed as JSON and neither the query string nor a form carries the `json.`-prefixed name.
The waived hits stay in `rule_ids` and appear in `field_declaration_waivers` as `{path_prefix, location, field_name, content_type, waived_rule_ids}`, naming both the declaration and the rules it waived; the request also carries the `field_declaration_waived` signal.
A `rich-text` declaration additionally keeps the legacy `rich_text_waived_rule_ids` list and `rich_text_waived` signal, so existing clients see the same result as before.

The assigned policy decides whether declarations are honoured: `managed_signatures.declarations` (`on`, default, or `off`) turns them off for that policy, and `managed_signatures.declaration_content_types` (an allowlist drawn from the six content types, empty for all honoured) intersects per content type.
In stacked policies `off` in any of them applies and the allowlists intersect.
A policy save that still carries the old `managed_signatures.rich_text_fields` key is refused with a pointer to this route; schema version 41 migrates existing entries (a plain argument name becomes both a `form` and a `query` declaration, a `json.`-prefixed name becomes one `json` declaration) and strips them from the policy.

```json
{
  "declarations": [
    { "path_prefix": "/kb/articles", "location": "form", "field_name": "body", "content_type": "rich-text" },
    { "path_prefix": "/api/snippets", "location": "json", "field_name": "content", "content_type": "shell" },
    { "path_prefix": "/api/queries", "location": "form", "field_name": "sql", "content_type": "sql" },
    { "path_prefix": "/admin/theme", "location": "form", "field_name": "css", "content_type": "theme-css", "import_hosts": ["fonts.example.com"] }
  ],
  "revision": 3
}
```
