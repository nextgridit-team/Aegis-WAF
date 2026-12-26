# README screenshots

## Take the documentation screenshots

Every screenshot linked from `README.md` and the current guides is taken by one command, which serves the built dashboard bundle with made-up data (reserved `example.com` hostnames, documentation addresses and a synthetic operator account):

```sh
make dashboard
npm --prefix tests ci
make doc-screenshots          # or: npm --prefix tests run screenshots
```

`tests/doc-screenshots.cjs` declares each fixed filename and viewport size in its `SIZES` table, writes the files under `docs/screenshots/`, and prints any unknown API endpoint or browser error. Set `BROWSER_EXECUTABLE` to choose a browser; pass `--out <dir>` to write elsewhere for review. Do not edit a screenshot after capture. The current set covers the README hero and guide illustrations, the protection-state captures, the policy editor and signature views, and the live traffic flow panel. Dated evidence captures from earlier acceptance and audit runs (the `redesign-audit/` directory, the full `live-traffic-flow/` matrix, the extra `protection-status/` variants and the dated acceptance images below) stay in place and are linked from this page as history.

The screenshot retake that replaces the committed images with output from this command is scheduled after the remaining v1.0 changes merge. The Live page capture is taken from the built bundle with synthetic server summary and event-tail data; retake it with the command above and confirm every image shows that commit's interface.

## Dashboard redesign audit — 2026-12-22

The `redesign-audit/` directory holds the stage-1 task-flow audit captures for the dashboard redesign (#248), produced by `tests/dashboard-walk.cjs` against the built bundle from the branch of the redesign document, with a stubbed management API serving synthetic fixtures (reserved `example.com`/documentation addresses only, no real traffic or credentials). The walker records full-page screenshots of every step of the six operator jobs plus dark, mobile (390 px) and empty states, the per-page API calls, console errors and the landing Tab focus order (`focus-order.json`); the run used for the document completed with 20 screenshots, 0 console errors and 0 failed steps. Regenerate with `cd tests && NODE_PATH=$PWD/node_modules BROWSER_EXECUTABLE=/path/to/chromium WALK_OUT=/tmp/aegis-dashboard-walk node dashboard-walk.cjs`. These images show the audited interface at that revision; they are audit evidence, not a claim about live proxy enforcement.

## Protection status — 2026-12-25

<a id="protection-status-2026-12-25"></a>

The `protection-status/` directory holds unedited captures from the passing `tests/applications-ui.cjs` fixture using the issue #481 changes. The fixture serves built application assets and synthetic applications, policies, certificates and statuses (reserved example domains, documentation addresses, no production traffic or credentials). It covers all five protection states in Applications and on the dashboard at 1440px, 820px and 390px in light and dark themes, the creation form with the Observe baseline preselected, and the Start blocking confirmation centered in an unscrolled viewport. The README and guide subset (applications/dashboard all-states light at 1440/820/390 and applications 1440 dark) is taken by `tests/doc-screenshots.cjs`; the remaining captures here are evidence from the fixture. The same fixture verifies totals position and wrapping at 1440px, 1024px and 820px, the card layout at phone and tablet widths, dashboard panel order and row limit, needs-first attention ordering, both confirmation wordings, the Off icon, totals links, the URL filter and clear action, keyboard selection, Start watching and confirmed Start blocking, shared-policy confirmation, hidden fix actions for read-only users, and separate certificate/upstream badges. The remaining captures from the same run are kept as evidence: creation form [1440 light](protection-status/application-create-1440-light.png), [1440 dark](protection-status/application-create-1440-dark.png), [820 light](protection-status/application-create-820-light.png), [820 dark](protection-status/application-create-820-dark.png), [390 light](protection-status/application-create-390-light.png), [390 dark](protection-status/application-create-390-dark.png); block confirmation [1440](protection-status/application-block-confirmation-1440-light.png), [820](protection-status/application-block-confirmation-820-light.png), [390](protection-status/application-block-confirmation-390-light.png); Applications in dark mode [1440](protection-status/applications-all-states-1440-dark.png), [820](protection-status/applications-all-states-820-dark.png), [390](protection-status/applications-all-states-390-dark.png); Dashboard in dark mode [1440](protection-status/dashboard-all-states-1440-dark.png), [820](protection-status/dashboard-all-states-820-dark.png), [390](protection-status/dashboard-all-states-390-dark.png). Regenerate with `PROTECTION_SCREENSHOT_DIR=$PWD/docs/screenshots/protection-status BROWSER_EXECUTABLE=/path/to/chromium npm --prefix tests run test:applications`.

## Tablet layout — 2026-12-25

<a id="tablet-layout-2026-12-25"></a>

The `tablet-layout/` directory holds unedited captures from the same `tests/applications-ui.cjs` fixture with six synthetic applications, including a long name, at 820px and 1024px in light and dark themes. They show the wrapped filter toolbar, the card layout with two cards side by side where they fit, and the absence of sideways scrolling. The fixture verifies 720px, 820px, 900px and 1024px in both themes with 0, 1 and 60 applications and long names: cards up to about 900 px of content width, a search field at least 240 px wide on its own line, the lists and count below it, and no page or list overflow. Regenerate with `TABLET_SCREENSHOT_DIR=$PWD/docs/screenshots/tablet-layout BROWSER_EXECUTABLE=/path/to/chromium npm --prefix tests run test:applications`.

## Applications workspace — 2026-10-27

`applications-overview.png`, `application-detail.png` and `application-dark.png` are unedited browser captures from the passing `tests/applications-ui.cjs` fixture, using the Applications changes in the working tree based on `74d1493`. The fixture serves the built application assets and intercepts APIs with synthetic applications, certificates, policies and request records. It verifies search/filtering, effective modes, CIDR overrides, missing data, request-to-exception drafting and saves, browser history, escaping and 320–1440px layouts. These images show the rendered UI; they do not establish live proxy enforcement or public certificate validity. No production settings or credentials appear. Run `BROWSER_EXECUTABLE=/path/to/chromium npm --prefix tests run test:applications` to regenerate them under `/tmp/aegis-applications-ui`.

## Earlier captures

The original front-page images listed in the first table are real browser screenshots from the isolated acceptance deployment, using application source revision `49f23edd0ff47e02486e8733431bd3c088303fd3` and synthetic traffic on 2026-10-25. They use example domains, a test-only administrator and disposable certificates. They contain no production traffic, real credentials or customer configuration. The captured interface supports light and dark modes; a button label describes the theme it switches to.

| README file                | Acceptance artifact            | Shown                                                |
| -------------------------- | ------------------------------ | ---------------------------------------------------- |
| `overview.png`             | `dashboard-1440.png`           | Traffic overview and system metrics, 1440px viewport |
| `certificates-current.png` | `certificates-dark.png`        | Uploaded and ACME-managed certificate inventory      |
| `signature-sets.png`       | `signature-set-loaded.png`     | Bundled CRS catalogue and explicitly loaded set      |
| `policies.png`             | `managed-signature-policy.png` | Custom group, CRS mode and application assignments   |

The overview is a viewport screenshot, so the dashboard's lower sections are below the frame. These images illustrate the interface, not attack coverage, benchmark performance or successful public-CA issuance.

## Acceptance fixture captures — historical

Build the application, install the browser-test dependencies and run the dedicated fixture from the repository root:

```sh
docker build -t aegis-waf:readme .
npm --prefix tests ci
(cd tests && npx playwright install chromium)
BROWSER_SCREENSHOT_FULL_PAGE=false BROWSER_ARTIFACT_DIR=/tmp/aegis-readme-shots \
  python3 tests/acme-browser.py aegis-waf:readme
```

Set `BROWSER_EXECUTABLE` if using an existing Chromium-compatible browser. The fixture creates temporary credentials, PostgreSQL, two app replicas, a Pebble test authority and an upstream; it removes its containers and data afterwards. Do not run acceptance fixtures against a real installation.

After a successful run, visually review the selected artifacts for relevance and accidental secrets, then copy them without editing the application content:

```sh
cp /tmp/aegis-readme-shots/dashboard-1440.png docs/screenshots/overview.png
cp /tmp/aegis-readme-shots/certificates-dark.png docs/screenshots/certificates-current.png
cp /tmp/aegis-readme-shots/signature-set-loaded.png docs/screenshots/signature-sets.png
cp /tmp/aegis-readme-shots/managed-signature-policy.png docs/screenshots/policies.png
```

Update the source revision/date above when refreshing them. Older screenshots in this directory remain available to the feature documents that link to them.

## Agent access, address objects and regional drill-down — 2026-10-25

`agent-access.png`, [address-objects.png](address-objects.png) and [regional-map.png](regional-map.png) were captured from the isolated acceptance deployment using local image `aegis-waf:agent-access-test` (`eb7b332cdfc1`), source included in the accompanying scoped-MCP/address-object change. The browser verified a real downloadable skill ZIP, object/group creation and scoped key creation. Only a non-secret synthetic key prefix appears. Regional UI counts use a synthetic US/Washington API fixture; MMDB enrichment and database sync are tested separately against the licensed small MaxMind test database. The images do not establish production City-dataset accuracy or external agent reasoning quality.

## Response provenance and live traffic — 2026-10-25

[response-status.png](response-status.png) and [live-traffic-map.png](live-traffic-map.png) come from the isolated final browser fixture (`aegis-waf:status-labels-test`, local image `9b2291f45ad3`, `/tmp/aegis-live-release`). The table includes real fixture upstream/WAF responses; the map animates actual allowed/blocked requests sent through the fixture. Private fixture clients use an explicitly logical unknown-location marker, not invented geographic positions. IP-object names and hostnames are synthetic. The live view also passed application filtering, pause/resume, reduced-motion behavior and four responsive widths.

`local-traffic-flow.png` was the `animated-local-flow.png` component capture from `tests/browser.cjs`, using isolated proxy hosts and observed test requests; it showed the host-only live diagram. It was removed with the Live traffic flow rebuild of 2026-12-24 (see the Live traffic flow section below); no production traffic or credentials are used.

## System, metrics and selective CAPTCHA — 2026-10-25

`system.png` and `bot-challenge.png` come from `/tmp/aegis-platform-browser-final`, the passing isolated browser/Pebble acceptance fixture for source revision `4cc198dccedbb8cefce558ef58dc083750fcf07a`. System shows local/shared counter selection and authenticated metrics discovery. The challenge shows the self-hosted verification page for a suspicious fixture client; ordinary clients were also verified to pass without a challenge. The test database, keys, certificates and cookies were disposable, and the challenge has expired. No production settings or traffic are shown.

## Configurable alerts — 2026-10-26

`alerts.png` is `alerts-1440.png` from `/tmp/aegis-alerts-browser-final`, the passing isolated browser/Pebble fixture for the configurable-alerting change. It shows a real recorded fixture CRS block producing an application-scoped alert and an administrator acknowledgement. The fixture also created a signed automation destination, sent its explicit test and verified 390px/1440px layouts. Receiver URLs, signing secrets and production traffic are not shown. This verifies the Aegis workflow against an isolated HTTP receiver, not delivery to live Slack/Discord/other third-party accounts or execution by an external AI agent.

## Live traffic flow — 2026-12-24

`live-traffic-flow/` holds unedited screenshots of the Live traffic flow redesign, captured from the passing `tests/local-flow-ui.cjs` fixture at 1440, 1024, 820 and 390 px in light and dark themes, each with the rows closed and with one row open showing the blocked explanation and newest-five list: [1440 light closed](live-traffic-flow/live-traffic-flow-1440-light-closed.png), [1440 light open](live-traffic-flow/live-traffic-flow-1440-light-open.png), [1440 dark closed](live-traffic-flow/live-traffic-flow-1440-dark-closed.png), [1440 dark open](live-traffic-flow/live-traffic-flow-1440-dark-open.png), [1024 light closed](live-traffic-flow/live-traffic-flow-1024-light-closed.png), [1024 light open](live-traffic-flow/live-traffic-flow-1024-light-open.png), [1024 dark closed](live-traffic-flow/live-traffic-flow-1024-dark-closed.png), [1024 dark open](live-traffic-flow/live-traffic-flow-1024-dark-open.png), [820 light closed](live-traffic-flow/live-traffic-flow-820-light-closed.png), [820 light open](live-traffic-flow/live-traffic-flow-820-light-open.png), [820 dark closed](live-traffic-flow/live-traffic-flow-820-dark-closed.png), [820 dark open](live-traffic-flow/live-traffic-flow-820-dark-open.png), [390 light closed](live-traffic-flow/live-traffic-flow-390-light-closed.png), [390 light open](live-traffic-flow/live-traffic-flow-390-light-open.png), [390 dark closed](live-traffic-flow/live-traffic-flow-390-dark-closed.png), [390 dark open](live-traffic-flow/live-traffic-flow-390-dark-open.png). The README copy is now the Live page screenshot below; this matrix remains evidence from the earlier panel fixture. They use synthetic example applications, domains and traffic (RFC 2606/5737 patterns only), not production data. The fixture also checks the summary figures, status limits with the 15-second fall, row order and focus, pause, Hide LAN traffic, search and paging for 0, 1, 5 and 60 applications, line widths, moving dots, reduced motion, the open-row block types, sources, newest five, every headline, Observe-only wording, LAN and shared-private advice, markup-like and long recorded values kept as text and polling only while a row is open.

## Live page — 2026-12-26

`live-page/live-page-1440-light.png` is the unedited README capture from `tests/doc-screenshots.cjs` against the built dashboard bundle and synthetic server summary and event-tail data. It shows the Live page: plain-language status and four live figures first, the world map and what traffic reaches, the trend chart, the who-and-what lists and the request log. `tests/live-page-ui.cjs` verifies the same page at 1440, 1024, 820 and 390 px in light and dark themes, Simple and Analyst, every filter path, pause, Wall view, open-row persistence, text escaping, formula-safe CSV copy, reduced motion and the empty, large and location-less scenarios. All applications, domains, addresses and figures are synthetic (RFC 2606/5737 patterns only).

## Policy-owned community mitigations — 2026-10-26

`rule-catalogue.png` is the unedited artifact from the passing `/tmp/aegis-policy-community-browser` acceptance run, captured on the policy-owned control implementation based on `68304f0`. It shows enable/disable, all/individual selection and per-rule coverage/compatibility in the actual policy editor with synthetic test data. The suite verifies selection persistence, existing groups/assignments and independent on/off enforcement on two replicas. It does not demonstrate complete CVE coverage or exploit prevention.

## Policy sensitivity and curated managed sets — 2026-10-26

<a id="policy-sensitivity-and-curated-managed-sets--2026-10-26"></a>

`curated-set-builder.png`, `policy-sensitivity.png` and [policy-sensitivity-custom.png](policy-sensitivity-custom.png) are unedited captures from the passing `/tmp/aegis-policy-ux-review` browser/Pebble fixture, using tested local image `aegis-waf:policy-ux` (`123a691a0952`) built on base `307e336` with the accompanying policy UX changes before commit. Names, policies and traffic are synthetic. The suite verifies selection persistence, source provenance, Observe defaults, Custom/preset round-tripping, preservation of policy tuning and enforcement through two replicas. The builder selects SQL detector 942100 for demonstration; it is not a recommended full-protection baseline or proof of complete SQL injection coverage. These screenshots show the actual interface, not a mockup or production traffic.

## Guided policy editor — 2026-10-26

`policy-editor-traffic.png` is the unedited desktop capture from `tests/policy-editor-ui.cjs`, using the policy editor changes on base `7c07c36`. It uses synthetic policies, address objects and assignments; no production traffic or credentials. The fixture checks exact untouched saves (including custom thresholds and fractional KiB), keyboard-operated mode choices/scales, scoped-exception validation and rule selection limits, country/address/method choices, failed-save recovery, 320–1440px layouts, dark mode and 200% zoom. Run `BROWSER_EXECUTABLE=/path/to/chromium npm --prefix tests run test:policies` after building the dashboard. This fixture verifies UI behavior; real API/proxy enforcement is covered separately by the isolated two-replica acceptance suite.

## Contextual help and local glossary — 2026-10-26

[context-help.png](context-help.png) and [help-glossary.png](help-glossary.png) are unedited captures from the passing `tests/context-help-ui.cjs` fixture, built on base `7c07c36` with the accompanying uncommitted policy-editor and contextual-help changes. The policy, signature-set metadata and account are synthetic. No production settings, keys, certificates or request data appear. The fixture checks help in policy, proxy-host, certificate-upload and agent-key forms, Escape/focus behavior, light dismissal, unchanged values, no management writes, local documentation links, 320–1440px layouts, dark mode and an effective 200% layout using viewport/pixel-density emulation. The separate policy fixture verifies full save round trips. These captures show the real rendered interface, not a mockup.
