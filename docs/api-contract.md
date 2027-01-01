# API contract validation

Aegis can compare application traffic against an imported OpenAPI contract. Stage 1
([#237](https://github.com/nextgridit-team/Aegis-WAF/issues/237)) stores one versioned
OpenAPI 3.0 or 3.1 document per application and derives its endpoint inventory at
`GET /api/sites/{id}/api-contract` and `GET /api/sites/{id}/api-contract/endpoints`.
Stage 2 validates requests against that document **in Observe**: every mismatch is
recorded on the request's access row, and no response is changed. Stage 1's
observed-traffic inventory records first seen, last seen and request count for
each endpoint, declared or undeclared (see [Observed traffic inventory](#observed-traffic-inventory)).
Optional per-application enforcement can block schema violations and undeclared
endpoints, with endpoint-scoped exceptions (see [Enforcement](#enforcement)).
An application without an enforcement setting behaves exactly as before, and an
application without an imported contract is not validated.

## What is checked

For each request to an application with a contract, Aegis matches the method and
path template first, then validates:

- path, query, header and cookie parameters (required presence, types, formats,
  enums and bounds);
- the request body content type against the operation's declared media types
  (exact, `type/*` or `*/*`), the required body, and the JSON or
  `application/x-www-form-urlencoded` body schema.

A request whose method and path match no declared endpoint is recorded as an
`undeclared_endpoint` violation. When the path matches a declared template but the
method does not, the violation names that template (`POST /pets/{petId}`); when no
template matches, it names the observed path, bounded and cleaned of control bytes
and NUL. Literal path segments take precedence over template parameters. A path
parameter never captures an empty segment: `/users/` is not a match for
`/users/{userId}`, while a template that declares the trailing slash itself
still matches it as a literal.

Query, header and cookie parameters the document does not declare are allowed;
the contract validates what it declares. A query key that extends a declared
parameter with brackets or a dot (`flag[x]`, `flag.a`) is not that parameter and
does not satisfy its presence; it is surfaced only for a parameter whose
declared shape (an unsupported style or an object) this validator refuses to
decode, so the anomaly is recorded instead of ignored. Unknown JSON body
properties are allowed unless the schema sets `additionalProperties: false`.

## Observed traffic inventory

Every request the contract validates is counted against its endpoint identity,
declared or undeclared:

- a declared operation is identified by its method and path template
  (`GET /users/{userId}`);
- a request whose path matches a declared template but whose method does not is
  identified by the matched template and the observed method, bounded and
  cleaned like the observed path (`DELETE /users/{userId}`);
- any other path is identified by the method and the bounded, cleaned observed
  path (`GET /internal/keys`).

The identity matches the `endpoint` recorded on a violation; the method and the
observed path are each bounded and cleaned of control bytes and NUL. Requests the
validator skips (answered at the gateway, bot or trap endpoints, temporary or
network blocks, WAF bypass, or already blocked for another reason) are not counted, so the
inventory describes the traffic the contract actually inspected.

`GET /api/sites/{id}/api-contract/endpoints` returns every endpoint the current
contract declares plus every observed undeclared endpoint, ordered by path then
method. Each entry carries `declared`, `request_count`, `first_seen` and
`last_seen`; a declared endpoint that has not yet seen traffic reports
`request_count: 0` and omits the timestamps. Observed entries are:

```json
{
  "method": "GET",
  "path": "/internal/keys",
  "parameters": null,
  "request_content_types": null,
  "declared": false,
  "request_count": 2,
  "first_seen": "2026-12-27T10:00:00Z",
  "last_seen": "2026-12-27T10:00:05Z"
}
```

Statistics live in their own table keyed by application, method and path, so a
contract re-import preserves counts and timestamps and only reclassifies the
stored rows as declared or undeclared against the new inventory. They are
written off the request path when the access-log batch is stored; a batch the
log writer drops is not counted. No request values are stored, only the method
and endpoint identity.

Cardinality is bounded: declared endpoints are limited by the contract import
limit, and at most 256 undeclared endpoints are retained per application — the
most recently seen win and older undeclared rows are evicted. A declared
endpoint is never evicted by that cap.

## Enforcement

Enforcement is opt-in per application and has no default change: an application
with no stored enforcement row keeps the Observe-only behavior, and its
validation, logging and inventory are unchanged. Two independent switches choose
what blocks:

- `schema_violations`: `observe` (default) or `block` — every schema mismatch
  follows this switch, and so do `anomaly` and `unsupported_keyword` violations:
  a request the validator could not judge (a bound hit or an unsupported schema
  fault) blocks in block mode rather than passing unvalidated.
- `undeclared_endpoints`: `observe` (default) or `block` — a request whose method
  and path match no declared operation follows this switch.

`GET /api/sites/{id}/api-contract/enforcement` returns
`{site_id, revision, schema_violations, undeclared_endpoints, exceptions}` and
defaults to `observe`, `observe`, `[]` at revision 0 when no row exists.
`PUT /api/sites/{id}/api-contract/enforcement` replaces the settings, requires
the current `revision` (409 when it differs), bumps the configuration version so
every replica refreshes its snapshot, and audits
`api_contract.enforcement_updated`. The route follows the application-scope
rules for administrators and agent keys, and MCP updates are simulation-gated
and receipt-bound (the receipt's dependency includes the contract and its
enforcement settings).

Endpoint-scoped exceptions let the operator keep selected traffic observed, or
enforce selected traffic while the application switch stays observed. Each
entry names:

- `method`: an HTTP method token (1–32 characters, upper-cased on save) or `*`
  for any method;
- exactly one of `path` (exact endpoint identity: a declared path template such
  as `/users/{userId}`, or the bounded observed path such as `/internal/keys`)
  or `path_prefix` (a prefix of the endpoint identity); either starts with `/`
  and fits 1024 bytes without control bytes;
- optional `rules`: at most 32 violation rule names; omitted or empty covers
  every violation at that endpoint;
- `action`: `observe` (default) exempts the matching violations from blocking;
  `block` blocks them even when the application class switch is `observe`. When
  matching entries disagree, `observe` wins.

The exception list is canonicalized (sorted and deduplicated) and holds at most
64 entries per application.

Endpoint matching and exception matching use the endpoint identity. When
enforcement can block a request, a request path that is not already in canonical
form (RFC 3986 dot segments removed and duplicate slashes merged) is refused
fail-closed as an `anomaly` on `path`; the class switches and endpoint
exceptions do not exempt it. An application that only observes keeps recording
and forwarding the path as sent.

When enforcement blocks a request, Aegis answers HTTP 403 with error code
`api_contract_violation` (JSON for machine clients, the block page otherwise)
and never forwards it to the upstream. The access row is still written: it has
`blocked: true`, the `api_contract_violation` signal, the `api_contract_blocked`
signal, `api_contract_anomaly` where applicable, and the full
`api_contract_violations` list; observed-traffic statistics count the request.
The same skip rules apply as in Observe: gateway-answered, bot and trap
endpoints, temporary or network blocks, WAF bypass and already-blocked requests
are not contract-validated. A blocking violation is answered after the method
policy and trap checks and before managed signature inspection.

Request explanations and simulation test payloads report contract enforcement as
the `api_contract` layer (`block` with status 403, or `observe` when exempted);
a recorded request under enforcement reports that layer unknown because the full
request body is not retained, and simulation metadata counts sampled requests of
an enforced application as uncaptured facts.

## Agent reads

Three compact per-application reads expose the contract state to agents without
the full endpoint list:

- `get_api_contract_inventory` (Read) mirrors `GET /api/sites/{id}/api-contract/summary`:
  the current contract, declared/seen/unseen and undeclared counts, counted
  requests, last seen time and the enforcement state (revision, both class
  switches and exception count).
- `get_api_contract_violations` (Read) mirrors `GET /api/sites/{id}/api-contract/violations`:
  the top endpoints by recorded violations in a window (1–1440 minutes, default
  60), with each endpoint's request and violation counts and at most its 8
  highest rule/field counts; the endpoint list is bounded to 1–50 rows (default
  10). The response holds aggregate counts and schema locations, never request
  values or client addresses.
- `list_undeclared_endpoints` (Read) mirrors `GET /api/sites/{id}/api-contract/undeclared`:
  the retained undeclared endpoints ordered by request count then most recently
  seen, bounded to 1–256 rows (default 50) with the total retained count.

Each tool takes `input.site_id`; an application-scoped key sees only its own
applications, and a single-application scope fills the id when it is omitted.
The management routes follow the same read scope and application-scope rules.
`POST /api/sites/{id}/api-contract` and `PUT /api/sites/{id}/api-contract/enforcement`
through MCP follow the normal simulation gate: `simulate_rule_impact` first, then
the exact operation with its single-use `simulation_id`, with the receipt bound
to the key, candidate and the application's contract and enforcement state.

## Where violations are logged

Violations join the existing access row in `api_contract_violations`, a JSON array
of objects:

```json
{
  "endpoint": "POST /users",
  "field": "body.email",
  "rule": "format",
  "detail": "email"
}
```

`endpoint` is the matched method and path template (or the observed path for an
undeclared endpoint), `field` is the location (`path.id`, `query.limit`,
`header.X-Request-Id`, `cookie.session`, `body.user.email`, `body.items[0].id`),
and `rule` names the failed check (for example `required`, `type`, `format`,
`enum`, `const`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`,
`multipleOf`, `minLength`, `maxLength`, `pattern`, `minItems`, `maxItems`,
`uniqueItems`, `minProperties`, `maxProperties`, `additionalProperties`,
`anyOf`, `oneOf`, `not`, `content_type`, `unexpected_body`, `invalid_json`,
`invalid_form`, `undeclared_endpoint`, `unsupported_keyword` or `anomaly`).
`detail` is a fixed word or schema fragment, never a request value.

An access row with violations carries the signal `api_contract_violation`; an
anomaly also carries `api_contract_anomaly`, and a violation refused by
enforcement carries `api_contract_blocked`. The structured list appears in
`GET /api/access-logs`, `GET /api/access-logs/{id}`, the JSON export, and the
structured security event stdout field `api_contract_violations`. Request values
are never logged. Rules are validated on raw schema paths; secrets and field
values stay out of the record.

## Supported schema keywords

The request validator implements this bounded subset of OpenAPI/JSON Schema:

- **Core:** `type` (including a type list), `nullable` (OpenAPI 3.0), `enum`,
  `const`, `$ref` (in-document `#/` pointers; recursive schemas work up to the
  depth limit), `allOf`, `anyOf`, `oneOf`, `not`.
- **Numbers:** `minimum`, `maximum`, `exclusiveMinimum` and `exclusiveMaximum`
  (both the 3.0 boolean form and the 3.1 numeric form), `multipleOf`.
- **Strings:** `minLength`, `maxLength` (Unicode code points), `pattern` (Go RE2
  syntax), `format`.
- **Arrays:** `items` (schema, or tuple array in 3.0; `false` rejects extra
  items), `prefixItems` (3.1), `minItems`, `maxItems`, `uniqueItems`.
- **Objects:** `properties`, `required`, `additionalProperties` (boolean or
  schema), `minProperties`, `maxProperties`.

Supported string formats are `date-time`, `date`, `time`, `email`, `uuid`,
`ipv4`, `ipv6`, `hostname`, `uri` and `byte`. Number formats `int32` and `int64`
enforce their integer ranges; `float` and `double` accept any JSON number. An
integer is judged on its exact JSON value: a spelling such as `1.0`, `1e2` or
`9223372036854775807.0` counts as that integer. An integer outside the int64
range is a `type` violation even when the schema names no format; when `format`
is `int32` or `int64` the range is reported as a `format` violation, including
for values beyond the float64 range, where the numeric bounds are still checked
exactly first. `multipleOf` is evaluated on the exact decimal value there too,
including a saturated exponent and a fractional value beyond the float64 range.
A number whose float64 conversion is zero while its written value is not is
judged on its exact decimal there as well, for the bounds, `multipleOf`,
`enum`, `const` and `uniqueItems`; serialized `number` parameters and form
values keep their exact text, so the same judgement applies to them.
Unknown formats are open per OpenAPI and impose no constraint.

## Unsupported keywords and fail-closed behavior

These assertion keywords are **not** implemented: `patternProperties`,
`propertyNames`, `dependentRequired`, `dependentSchemas`, `dependencies`, `if`,
`then`, `else`, `contains`, `minContains`, `maxContains`, `unevaluatedProperties`,
`unevaluatedItems`, `additionalItems`, `contentEncoding`, `contentMediaType`,
`contentSchema`, and any other assertion keyword outside the supported list.
Boolean schema `false`, an external or missing `$ref`, a `pattern` that does not
compile in RE2, an unsupported type name, a parameter `content` schema, a
parameter style other than `form` (query/cookie) or `simple` (path/header), a
media type `encoding`, and object-valued parameters are also unsupported.

Aegis never silently treats an unsupported keyword or schema fault as valid: when
a request reaches that schema node, validation records an `anomaly` (or
`unsupported_keyword` naming the keyword), carries `api_contract_anomaly`, and
stops validating that request. External references are never fetched.

## Supported parameter and body serialization

- Query and cookie parameters use the default `form` style; `explode: true`
  passes arrays as repeated keys and `explode: false` splits comma-separated
  values. Path and header parameters use `simple` (comma-separated arrays). A
  cookie array may repeat the cookie name, and every repeated value is
  validated; repeated scalar query, cookie and header values are likewise all
  validated on their own, so a later value cannot evade the schema.
- Parameter values are parsed into the declared schema type (`integer`, `number`,
  `boolean`, `string`); a value that cannot be parsed is a `type` violation.
- Request bodies validate `application/json` and `*+json` as JSON, and
  `application/x-www-form-urlencoded` as a flat form object. Duplicate JSON
  object keys are rejected as `invalid_json` with detail `duplicate key`, the
  way the managed-inspection decoder rejects them, because readers that keep
  the first value or reject duplicates can see a different body. Duplicate form
  object keys are rejected as `invalid_form` with detail `duplicate key` unless
  the key names a declared array property, whose repeated keys encode its
  items. A declared XML, multipart or other media type that matches a request
  is recorded as an anomaly because its body schema cannot be validated.

## Bounds

Validation is bounded; hitting any limit records an `anomaly` and stops the
request's validation:

| Limit | Value |
| --- | --- |
| Request body read for validation | 1 MiB |
| Query string | 64 KiB, 256 values |
| JSON body depth / values | 32 / 4,096 |
| Schema depth / `$ref` resolutions per request | 32 / 64 |
| Schema nodes compiled per contract | 8,192 |
| Validation steps per request | 4,096 |
| Violations stored per request | 32 (the last slot becomes the anomaly) |
| Enforcement exceptions per application / rules per exception | 64 / 32 |
| Enforcement exception path / method | 1,024 bytes / 32 bytes |
| `pattern` length / `enum` values / `properties` and `required` entries / unique-array check | 512 bytes / 256 / 256 / 256 items |
| Path-template match steps | 256 |

The body read is replayed to the upstream wrapped as a bounded replay body, so
forwarding still sees every byte even when validation stops at a limit. A limit
hit is visible on the row; it is never silently accepted.

## Verification

`internal/app/openapi_validate_test.go` covers every supported keyword, format,
parameter location and serialization, body content type and every bound.
`internal/app/api_contract_validation_test.go` drives the management import,
snapshot refresh and public request path end to end (response unchanged, body
replayed intact, stored row). `internal/app/api_contract_enforcement_test.go`
covers the opt-in enforcement switches, endpoint-scoped exceptions, fail-closed
anomalies, application-scoped visibility and the held-out efficacy set with
enforcement on (every schema-violating attack refused, every conforming
legitimate request forwarded). `tests/api-contract/` holds a self-authored
real-world-shaped specification and held-out-shaped cases: the efficacy test
requires zero violations on every conforming legitimate request and the named
violation on every schema-violating attack request.
