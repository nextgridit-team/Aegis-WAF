# README screenshots

<a id="gallery"></a>

## Gallery

These are real application screens with made-up traffic and example domains.

- **See what is happening:** [live page, simple view](live-page/live-page-simple-1440-light.png) · [live page, analyst view](live-page/live-page-analyst-1440-light.png) · [live page on a phone](live-page/live-page-390-light.png) · [dashboard](overview.png)
- **Set up protection:** [policies](policies.png) · [sensitivity](policy-sensitivity.png) · [signature sets](signature-sets.png) · [building your own set](curated-set-builder.png) · [community rules](rule-catalogue.png)
- **Decide who gets in:** [a login in front of your apps](application-access.png)
- **Run it:** [certificates](certificates-current.png) · [alerts](alerts.png) · [agent access](agent-access.png) · [system and metrics](system.png) · [the human check visitors see](bot-challenge.png)

The README shows the [top of the live page](live-page/live-page-top-1440-light.png).

## Take the documentation screenshots

Every screenshot linked from `README.md` and the current guides is taken by one command, which serves the built dashboard bundle with made-up data (reserved `example.com` hostnames, documentation addresses and a synthetic operator account):

```sh
npm --prefix tests ci
make doc-screenshots          # builds the dashboard; or: make dashboard then npm --prefix tests run screenshots
```

`tests/doc-screenshots.cjs` declares each fixed filename and viewport size in its `SIZES` table, writes the files under `docs/screenshots/`, and prints any unknown API endpoint or browser error. Set `BROWSER_EXECUTABLE` to choose a browser; pass `--out <dir>` to write elsewhere for review. Do not edit a screenshot after capture. The current set covers the README hero and guide illustrations, the protection-state captures, the policy editor and signature views, and the Live page in Simple, Analyst and on a phone. Dated evidence captures from earlier acceptance and audit runs (the `redesign-audit/` directory, the extra `protection-status/` variants and the dated acceptance images below) stay in place and are linked from this page as history.

The screenshot retake replaces the committed images with output from this command on the commit that holds the current Live page. Retake it with the command above and confirm every image shows that commit's interface.

## First start — 2026-12-30

<a id="first-start-2026-12-30"></a>

The `first-start/` directory holds unedited captures from `tests/doc-screenshots.cjs` against the built dashboard bundle and synthetic API data: the setup screen asking for the setup code, administrator name and password, and the empty dashboard showing **Add your first application** with the three setup steps and the main **Add application** button. Both are captured at 1440 px and 390 px in light and dark themes. The setup screen uses no real code or password; the empty dashboard uses no traffic or applications. The `overview.png` dashboard capture also shows the watching-only notice for the fixture's **Legacy console** application, which says that attacks are recorded but not blocked yet and offers **Start blocking**. Regenerate with `make doc-screenshots`.

## Dashboard redesign audit — 2026-12-22

The `redesign-audit/` directory holds the stage-1 task-flow audit captures for the dashboard redesign (#248), produced by `tests/dashboard-walk.cjs` against the built bundle from the branch of the redesign document, with a stubbed management API serving synthetic fixtures (reserved `example.com`/documentation addresses only, no real traffic or credentials). The walker records full-page screenshots of every step of the six operator jobs plus dark, mobile (390 px) and empty states, the per-page API calls, console errors and the landing Tab focus order (`focus-order.json`); the run used for the document completed with 20 screenshots, 0 console errors and 0 failed steps. Regenerate with `cd tests && NODE_PATH=$PWD/node_modules BROWSER_EXECUTABLE=/path/to/chromium WALK_OUT=/tmp/aegis-dashboard-walk node dashboard-walk.cjs`. These images show the audited interface at that revision; they are audit evidence, not a claim about live proxy enforcement.

## Protection status — 2026-12-25

<a id="protection-status-2026-12-25"></a>

The `protection-status/` directory holds unedited captures from the passing `tests/applications-ui.cjs` fixture using the issue #481 changes. The fixture serves built application assets and synthetic applications, policies, certificates and statuses (reserved example domains, documentation addresses, no production traffic or credentials). It covers all five protection states in Applications and on the dashboard at 1440px, 820px and 390px in light and dark themes, the creation form with the Observe baseline preselected, and the Start blocking confirmation centered in an unscrolled viewport. The README and guide subset (applications/dashboard all-states light at 1440/820/390 and applications 1440 dark) is taken by `tests/doc-screenshots.cjs`; the remaining captures here are evidence from the fixture. The same fixture verifies totals position and wrapping at 1440px, 1024px and 820px, the card layout at phone and tablet widths, dashboard panel order and row limit, needs-first attention ordering, both confirmation wordings, the Off icon, totals links, the URL filter and clear action, keyboard selection, Start watching and confirmed Start blocking, shared-policy confirmation, hidden fix actions for read-only users, and separate certificate/upstream badges. The remaining captures from the same run are kept as evidence: creation form [1440 light](protection-status/application-create-1440-light.png), [1440 dark](protection-status/application-create-1440-dark.png), [820 light](protection-status/application-create-820-light.png), [820 dark](protection-status/application-create-820-dark.png), [390 light](protection-status/application-create-390-light.png), [390 dark](protection-status/application-create-390-dark.png); block confirmation [1440](protection-status/application-block-confirmation-1440-light.png), [820](protection-status/application-block-confirmation-820-light.png), [390](protection-status/application-block-confirmation-390-light.png); Applications in dark mode [1440](protection-status/applications-all-states-1440-dark.png), [820](protection-status/applications-all-states-820-dark.png), [390](protection-status/applications-all-states-390-dark.png); Dashboard in dark mode [1440](protection-status/dashboard-all-states-1440-dark.png), [820](protection-status/dashboard-all-states-820-dark.png), [390](protection-status/dashboard-all-states-390-dark.png). Regenerate with `PROTECTION_SCREENSHOT_DIR=$PWD/docs/screenshots/protection-status BROWSER_EXECUTABLE=/path/to/chromium python3 tests/browser_suites.py run applications`.

## Tablet layout — 2026-12-25

<a id="tablet-layout-2026-12-25"></a>

The `tablet-layout/` directory holds unedited captures from the same `tests/applications-ui.cjs` fixture with six synthetic applications, including a long name, at 820px and 1024px in light and dark themes. They show the wrapped filter toolbar, the card layout with two cards side by side where they fit, and the absence of sideways scrolling. The fixture verifies 720px, 820px, 900px and 1024px in both themes with 0, 1 and 60 applications and long names: cards up to about 900 px of content width, a search field at least 240 px wide on its own line, the lists and count below it, and no page or list overflow. Regenerate with `TABLET_SCREENSHOT_DIR=$PWD/docs/screenshots/tablet-layout BROWSER_EXECUTABLE=/path/to/chromium python3 tests/browser_suites.py run applications`.

## Applications workspace — 2026-10-27

`applications-overview.png`, `application-detail.png` and `application-dark.png` are unedited browser captures from the passing `tests/applications-ui.cjs` fixture, using the Applications changes in the working tree based on `74d1493`. The fixture serves the built application assets and intercepts APIs with synthetic applications, certificates, policies and request records. It verifies search/filtering, effective modes, CIDR overrides, missing data, request-to-exception drafting and saves, browser history, escaping and 320–1440px layouts. These images show the rendered UI; they do not establish live proxy enforcement or public certificate validity. No production settings or credentials appear. Run `BROWSER_EXECUTABLE=/path/to/chromium python3 tests/browser_suites.py run applications` to regenerate them under `/tmp/aegis-applications-ui`.

## Earlier captures

The original front-page images came from the isolated acceptance deployment, using application source revision `49f23edd0ff47e02486e8733431bd3c088303fd3` and synthetic traffic on 2026-10-25. They use example domains, a test-only administrator and disposable certificates. They contain no production traffic, real credentials or customer configuration. The captured interface supports light and dark modes; a button label describes the theme it switches to. The current files of the same names are now taken by `tests/doc-screenshots.cjs`; the table records the original acceptance artifacts.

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

## Response provenance — 2026-10-25

[response-status.png](response-status.png) comes from the isolated final browser fixture (`aegis-waf:status-labels-test`, local image `9b2291f45ad3`, `/tmp/aegis-live-release`). The table includes real fixture upstream/WAF responses. Private fixture clients use an explicitly logical unknown-location marker, not invented geographic positions. IP-object names and hostnames are synthetic.

## System, metrics and selective CAPTCHA — 2026-10-25

`system.png` and `bot-challenge.png` come from `/tmp/aegis-platform-browser-final`, the passing isolated browser/Pebble acceptance fixture for source revision `4cc198dccedbb8cefce558ef58dc083750fcf07a`. System shows local/shared counter selection and authenticated metrics discovery. The challenge shows the self-hosted verification page for a suspicious fixture client; ordinary clients were also verified to pass without a challenge. The test database, keys, certificates and cookies were disposable, and the challenge has expired. No production settings or traffic are shown.

## Configurable alerts — 2026-10-26

`alerts.png` is `alerts-1440.png` from `/tmp/aegis-alerts-browser-final`, the passing isolated browser/Pebble fixture for the configurable-alerting change. It shows a real recorded fixture CRS block producing an application-scoped alert and an administrator acknowledgement. The fixture also created a signed automation destination, sent its explicit test and verified 390px/1440px layouts. Receiver URLs, signing secrets and production traffic are not shown. This verifies the Aegis workflow against an isolated HTTP receiver, not delivery to live Slack/Discord/other third-party accounts or execution by an external AI agent.

## Live page — 2026-12-26

`live-page/live-page-simple-1440-light.png`, `live-page/live-page-analyst-1440-light.png` and `live-page/live-page-390-light.png` are the unedited README and guide captures from `tests/doc-screenshots.cjs` against the built dashboard bundle and synthetic server summary and event-tail data. They show the Live page in Simple and Analyst view and at phone width: plain-language status and four live figures first, the world map and what traffic reaches, the trend chart, the who-and-what lists and the request log. The sample shows a rising attack and a second incident. `tests/live-page-ui.cjs` verifies the same page at 1440, 1024, 820 and 390 px in light and dark themes, Simple and Analyst, every filter path, pause, Wall view, open-row persistence, text escaping, formula-safe CSV copy, reduced motion and the empty, large and location-less scenarios. All applications, domains, addresses and figures are synthetic (RFC 2606/5737 patterns only).

## Policy-owned community mitigations — 2026-10-26

`rule-catalogue.png` is the unedited artifact from the passing `/tmp/aegis-policy-community-browser` acceptance run, captured on the policy-owned control implementation based on `68304f0`. It shows enable/disable, all/individual selection and per-rule coverage/compatibility in the actual policy editor with synthetic test data. The suite verifies selection persistence, existing groups/assignments and independent on/off enforcement on two replicas. It does not demonstrate complete CVE coverage or exploit prevention.

## Policy sensitivity and curated managed sets — 2026-10-26

<a id="policy-sensitivity-and-curated-managed-sets--2026-10-26"></a>

`curated-set-builder.png`, `policy-sensitivity.png` and [policy-sensitivity-custom.png](policy-sensitivity-custom.png) are unedited captures from the passing `/tmp/aegis-policy-ux-review` browser/Pebble fixture, using tested local image `aegis-waf:policy-ux` (`123a691a0952`) built on base `307e336` with the accompanying policy UX changes before commit. Names, policies and traffic are synthetic. The suite verifies selection persistence, source provenance, Observe defaults, Custom/preset round-tripping, preservation of policy tuning and enforcement through two replicas. The builder selects SQL detector 942100 for demonstration; it is not a recommended full-protection baseline or proof of complete SQL injection coverage. These screenshots show the actual interface, not a mockup or production traffic.

## Guided policy editor — 2026-10-26

`policy-editor-traffic.png` is the unedited desktop capture from `tests/policy-editor-ui/`, using the policy editor changes on base `7c07c36`. It uses synthetic policies, address objects and assignments; no production traffic or credentials. The fixture checks exact untouched saves (including custom thresholds and fractional KiB), keyboard-operated mode choices/scales, scoped-exception validation and rule selection limits, country/address/method choices, failed-save recovery, 320–1440px layouts, dark mode and 200% zoom. Run `BROWSER_EXECUTABLE=/path/to/chromium python3 tests/browser_suites.py run policies` after building the dashboard. This fixture verifies UI behavior; real API/proxy enforcement is covered separately by the isolated two-replica acceptance suite.

## Contextual help and local glossary — 2026-10-26

[context-help.png](context-help.png) and [help-glossary.png](help-glossary.png) are unedited captures from the passing `tests/context-help-ui.cjs` fixture, built on base `7c07c36` with the accompanying uncommitted policy-editor and contextual-help changes. The policy, signature-set metadata and account are synthetic. No production settings, keys, certificates or request data appear. The fixture checks help in policy, proxy-host, certificate-upload and agent-key forms, Escape/focus behavior, light dismissal, unchanged values, no management writes, local documentation links, 320–1440px layouts, dark mode and an effective 200% layout using viewport/pixel-density emulation. The separate policy fixture verifies full save round trips. These captures show the real rendered interface, not a mockup.

## Under attack — 2027-01-01

<a id="under-attack-2027-01-01"></a>

The `under-attack.png` capture is taken by `tests/doc-screenshots.cjs` against the built dashboard bundle with the same synthetic fixture data: the Customer portal application page with **Under attack is on**, started by the synthetic operator with a made-up reason and end time, and **Extend** and **End now** buttons. No real traffic, credentials or operator action are shown. Regenerate with `make doc-screenshots` after `make dashboard`.
