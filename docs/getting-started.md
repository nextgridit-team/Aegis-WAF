# Get your first application protected

Technical term unfamiliar? Click the **?** beside it for a short explanation and a link to the built-in guide. **Help & glossary** in the dashboard header opens all topics; the [same glossary](glossary.md) is available here. The built-in explanations work without Internet access.

## Install with the script

The one-line installer is the standard way for Docker on Linux or macOS, for a Proxmox VE host and for a Kubernetes, OKD or OpenShift cluster:

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh
```

With Docker it checks the system, Docker, Docker Compose v2, the free disk space and ports 80, 443 and 9090 before it downloads anything. It downloads `compose.yaml` for one build into `~/aegis-waf`, creates the four key files in `secrets/` with the same names, values and permissions as `scripts/bootstrap-secrets.py`, downloads the Aegis and database images (about 143 MB, trying again when a registry fails for a moment) and only then starts Aegis and waits until it is healthy. A failed image download is reported apart from a failed start: it names the registry, says that nothing is lost and prints the command that continues the installation, and a missing tag, a full disk or a Docker Hub download limit are not tried again. It does not install Docker and never calls `sudo`. [Read the script first](../install.sh).

Installed in about 18 seconds: ten installations with the one-line command and no options, one after another, each in a new, empty Docker so every run downloaded both images (about 143 MB).

| | Seconds |
| --- | --- |
| Fastest | 16.1 |
| Median | 17.8 |
| Average | 17.6 |
| Slowest | 18.3 |

Measured on an AMD Ryzen 9 7950X3D with 124 GB of memory while other test work ran at the same time; installing Docker is not included, and slower computers and connections take longer. Builds e86fe71f (7 runs) and 6f01f200 (3 runs). All ten finished with Aegis and its database healthy. Afterwards a script created the administrator, added a first application and turned on blocking in 0.8 to 1.2 seconds; a person needs longer to fill in the forms.

The script finds out what this computer is. It runs on 64-bit Linux (Intel/AMD or ARM), a Raspberry Pi with a 64-bit system, and macOS (Intel or Apple chips) with Docker Desktop, OrbStack or Colima. A 32-bit Raspberry Pi stops with a message that a 64-bit system is needed, and a Raspberry Pi with less than 2 GB of memory gets a warning: allow at least 1 GB of free memory for Aegis and PostgreSQL, because the database grows as it records requests ([Raspberry Pi measurements](deployment.md#raspberry-pi-and-64-bit-arm)). On Windows, run the same line inside [WSL](https://learn.microsoft.com/windows/wsl/install); it counts as Linux there, and a plain Windows Command Prompt or PowerShell cannot run it.

The dashboard is published on this computer's private network address over HTTPS, using `MANAGEMENT_TLS=auto` (a self-signed certificate until you add your own), so you can open it from another computer on the same network. Your browser shows a certificate warning once; accept it to reach setup. A release without automatic HTTPS, such as `v1.0.0` or a `stable` tag that points to one, installs with the dashboard on this computer only over plain HTTP and prints one sentence with the tunnel command to open it from another computer. A computer with only a public address keeps the dashboard on localhost and shows an SSH tunnel instead, because a host firewall does not protect ports Docker publishes. It is never published on a public address.

| Option | Default | Meaning |
| --- | --- | --- |
| `--dir <folder>` | `~/aegis-waf` | Installation folder |
| `--version <tag>` | `latest` | Image tag to install: `latest`, `stable` or a version tag such as `v1.0.0`; a release without automatic HTTPS for the dashboard installs with the dashboard on this computer only |
| `--target <platform>` | Docker when available, Proxmox on a Proxmox VE host | `docker`, `proxmox`, `kubernetes`, `okd` or `openshift` |
| `--yes` | off | Do not ask before creating a Proxmox container or installing into a cluster |
| `--http-port <port>` | `80` | Host port for web traffic, Docker only |
| `--https-port <port>` | `443` | Host port for secure web traffic, Docker only |
| `--management-port <port>` | `9090` | Host port for the dashboard, Docker only |
| `--local-only` | off | Keep the Docker dashboard on this computer (localhost only) |
| `--dry-run` | off | Show what would happen and change nothing |
| `--vmid <id>` | next free ID | Proxmox: container ID |
| `--storage <name>` | a storage with room (`local-lvm` when it fits) | Proxmox: storage for the container disk |
| `--bridge <name>` | `vmbr0` | Proxmox: network bridge |
| `--memory <MB>` | `2048` | Proxmox: guest memory |
| `--cores <count>` | `2` | Proxmox: guest CPU cores |
| `--disk <GB>` | `10` | Proxmox: guest disk size |

`latest` is the default and stays the default. `--version stable` finds the newest finished release, shows it in the plan and downloads the files of exactly that release while keeping the `stable` image tag; when no finished release exists yet it stops before changing anything. A version tag, such as `v1.0.0`, stays on that version. It never overwrites existing keys or data: a second run on a running installation changes nothing and prints the update command; when Aegis is installed but not running, such as after a failed first start, it downloads the images if needed, starts Aegis again with the existing settings and keys, and stops with an error when it still cannot start. An existing database volume without the matching keys in `secrets/` stops the script with an explanation. A release without automatic HTTPS, such as `v1.0.0`, installs without an error: the dashboard stays on `http://localhost` for this computer only and the script prints one sentence with the tunnel command to open it from another computer. `--local-only` keeps the dashboard on this computer for any release, over HTTPS when the release supports automatic HTTPS; `--dir`, `--http-port`, `--https-port`, `--management-port` and `--dry-run` work with it, and cluster installs work with `--target` and `--yes` and refuse the Docker-only port options and `--local-only`.

### Install into a cluster

Use the same line with a cluster target. `--target kubernetes` installs `deploy/kubernetes`; `--target okd` and `--target openshift` install `deploy/okd`:

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh -s -- --target kubernetes
```

**Docker is the standard on every platform.** When Docker is available the script uses it without asking about clusters, and ends with one line saying how to install into a cluster instead. On a Proxmox VE host it creates a container for Aegis instead of installing Docker on the host, unless `--target docker` is given. A cluster is used only when `--target kubernetes`, `--target okd` or `--target openshift` is given; `--target docker` always means Docker. A computer without Docker but with a reachable cluster stops before changing anything and explains both ways: install Docker, or run the same command again with the target the script detected. The port options and `--local-only` apply to Docker only and are refused with a cluster target.

The script reads the current `kubectl` or `oc` context, recognizes Kubernetes and OKD or OpenShift by their API groups, and refuses a target that does not match the cluster. It prints the cluster name, the context and the namespace `aegis-waf`, and needs a `yes` answer or `--yes` before it changes anything, because the selected cluster may be someone's production system.

Before it creates or changes anything it checks that your user may create the namespace (or project) and its resources in namespace `aegis-waf`, that the cluster has a default storage class, and that Aegis is not already installed. A second run prints the existing installation and the `port-forward` command and changes nothing.

It then downloads `deploy/kubernetes` and, for OKD or OpenShift, `deploy/okd` for the chosen image version into the install folder, sets the image tag to match, creates the four key files in `secrets/` with the same names, values and permissions as `scripts/bootstrap-secrets.py`, and creates the Secret `aegis-waf-secrets` from those files. Existing keys, the cluster Secret and database data are never overwritten; an existing local `secrets/` folder is reused. Keep a copy of `secrets/` somewhere safe: it is needed to restore a backup. Keys never appear on a command line or in a log.

The script waits until Aegis is ready, then shows how to open the dashboard. In a cluster the dashboard has no Service or Route and stays private: open it with

```sh
kubectl -n aegis-waf port-forward deployment/aegis-waf 9090:9090
```

and browse to `http://localhost:9090/` on the same computer. When the installer creates the namespace, `deploy/okd` removes the fixed database user and group so OKD or OpenShift assigns its own IDs. OKD and OpenShift installation is experimental until it has been run on a real OKD or OpenShift cluster. [Public address, updates and storage](kubernetes.md).

### Install on a Proxmox VE host

On a Proxmox VE host, run the same one-line command as `root` on the host. The script notices Proxmox VE and does not install Docker on the host: it shows a plan and asks once, then creates its own unprivileged container (next free ID, a storage with room, bridge `vmbr0`, DHCP, automatic start, 2 processor cores, 2048 MB memory and a 10 GB disk, each settable with `--vmid`, `--storage`, `--bridge`, `--memory`, `--cores` and `--disk`). Inside the container it installs Docker and runs the same `install.sh` with the same version, and the run ends with the dashboard address and setup code.

Nothing is installed or changed on the host itself, and other guests are never touched. `--dry-run` shows the plan without changing anything and `--yes` skips the question. `--target proxmox` picks this way by hand, including on a Proxmox VE host that is itself a virtual machine, and `--target docker` forces Docker on the host. A second run finds the existing container and shows how to open, update and remove it. If a run fails halfway, it removes only the container it created, after checking that it is the right one, and leaves a container that already holds Aegis files in place. [Proxmox VE guide](proxmox.md).

### Update the script installation

Back up PostgreSQL and the external encryption key first ([backup steps](deployment.md#backups-and-recovery)). Then run this one command; it pulls the newest build of the image tag in `.env` and starts it, keeping the keys in `secrets/`, the settings in `.env` and the database:

```sh
cd ~/aegis-waf && docker compose up -d --pull always --no-deps --wait app
```

`COMPOSE_FILE` in `.env` keeps the management HTTPS overlay in use. To choose another image tag, change `AEGIS_IMAGE` in `.env` first and read the [release notes](https://github.com/nextgridit-team/Aegis-WAF/releases) for schema changes before going back to an older version ([go back to an earlier version](#go-back-to-an-earlier-version)). The [update and recover](updating.md) guide covers the same steps for other deployments.

### Go back to an earlier version

Read the [release notes](https://github.com/nextgridit-team/Aegis-WAF/releases) for the schema version first. A build older than a schema change needs the database restored from the backup you took before the update; a build with the same schema needs only the earlier image. Set `AEGIS_IMAGE` in `.env` to the earlier version tag or digest, then run the update command above. The [update and recover](updating.md#go-back-to-an-earlier-version) guide covers the full sequence.

### Remove Aegis but keep its data

Stop and remove the containers, keeping the PostgreSQL volume and the keys so you can start again later:

```sh
cd ~/aegis-waf
docker compose down
```

### Remove Aegis and its data

Delete the database volume and the installation folder, including the keys:

```sh
cd ~/aegis-waf
docker compose down -v
cd ..
rm -rf ~/aegis-waf
```

`docker compose down -v` deletes the PostgreSQL volume. Only run it when you mean to lose the configuration, certificates and traffic history; keep a copy of `secrets/` first if you might restore a backup.

For a Kubernetes, OKD or OpenShift installation, `kubectl delete namespace aegis-waf` (or `oc delete namespace aegis-waf`) removes Aegis and its data; there is no separate removal that keeps the data. [Kubernetes and OKD](kubernetes.md#remove).

## Start Aegis and create an administrator

Follow [Getting started](../README.md#getting-started) for Docker, Kubernetes or OKD, or the [deployment guide](deployment.md). The same published image runs on Linux/amd64 and 64-bit ARM (`linux/arm64`), including Raspberry Pi 5 with a 64-bit system (measured), Raspberry Pi 4 with a 64-bit system (should work, still experimental) and Macs with Apple silicon through Docker (still experimental). [Requirements and Raspberry Pi measurements](deployment.md#raspberry-pi-and-64-bit-arm). The default management address is `http://localhost:9090` on the Docker host. Read the setup code from `secrets/bootstrap_secret` locally (or `/config/bootstrap_secret` when `/config` is mounted), then create your administrator in the browser using a unique 14–72-byte password. There are no default credentials; the setup code does not reset an existing account.

A new installation also starts with three cautious alert rules — **Unusual blocked requests** (4 blocked requests in 5 minutes, all applications, 15-minute cooldown), **Certificate close to expiry** (following each certificate's renewal schedule) and **Failed certificate renewals** — and no destination. Without a destination, an alert only appears in the dashboard inbox and nobody is notified; add a destination under **Alerts** and select it on the rule to be notified or to wake an agent through the signed automation webhook.

The setup screen asks for the setup code, an administrator name and a unique password of 14–72 bytes:

![First-start setup screen with the Setup code, Username and Password fields](screenshots/first-start/setup-1440-light.png)

[Dark theme](screenshots/first-start/setup-1440-dark.png) · [390 px](screenshots/first-start/setup-390-light.png) · [390 px dark](screenshots/first-start/setup-390-dark.png)

After signing in, a new installation has no application yet. The dashboard then shows one clear next step, **Add your first application**, with the same three steps as the Applications page: prepare TLS, connect the application, and verify traffic.

![First dashboard with Add your first application and the three setup steps](screenshots/first-start/dashboard-1440-light.png)

[Dark theme](screenshots/first-start/dashboard-1440-dark.png) · [390 px](screenshots/first-start/dashboard-390-light.png) · [390 px dark](screenshots/first-start/dashboard-390-dark.png)

For a server or Dockge deployment, use the [HTTPS management instructions](deployment.md#remote-https-management). A browser on your laptop cannot reach the server through the laptop's localhost address.

## Choose an image tag and update

The one-line install uses `latest`, the newest build. To update it, run this one command in the installation folder:

```sh
cd ~/aegis-waf && docker compose up -d --pull always --no-deps --wait app
```

`latest` follows every change on main as soon as it is merged and its build has passed. [compose.yaml](../compose.yaml) uses `latest` when `AEGIS_IMAGE` is not set; the nightly rebuild of `latest` also refreshes the base image.

| Tag | What you get |
| --- | --- |
| `latest` | Every change on main as soon as it is merged and its build has passed. The newest features and fixes. |
| `stable` | The newest finished release. It changes when a final release is published, not for release candidates. |
| A version tag, such as `v1.0.0` | Changes only when you choose another version. Choose a version to stay put. |
| A pinned digest | The strictest form of a version: the exact image, fixed until you change it. |

**The install options.** `--version stable` picks the newest finished release; it moves only when a new finished release is published, and it does not have the newest features yet — the newest finished release does not serve the dashboard over HTTPS automatically from the first start, so on Docker it installs with the dashboard on `http://localhost` for this computer only and prints the tunnel command. `--version v1.0.0` (a version tag) stays on that version until you choose another. Both update with the one command above.

To use another tag, set `AEGIS_IMAGE` in `.env` in the deployment directory (version tags start with `v1.0.0`; check the [releases](https://github.com/nextgridit-team/Aegis-WAF/releases) for what is published):

```dotenv
AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf:stable
```

Nothing updates itself. Back up the PostgreSQL database and keep the external encryption key with the backup (or back up the whole `/config` folder together with the database when it is mounted): an update can change the database schema, and going back to an older image needs the backup ([backup steps](deployment.md#backups-and-recovery)).

```sh
umask 077
docker compose exec -T db pg_dump -U aegis_waf -d aegis_waf -Fc > aegis-waf.dump
```

To update `latest`, `stable` or the version tag you installed, run this one command in the deployment directory; it pulls the newest build of that tag and starts it, keeping the keys, settings and data:

```sh
docker compose up -d --pull always --no-deps --wait app
```

To go back to an earlier version, read the [release notes](https://github.com/nextgridit-team/Aegis-WAF/releases) for the schema version first. A build older than a schema change needs the database restored from the backup you took before the update; a build with the same schema needs only the earlier image. Set `AEGIS_IMAGE` in `.env` to the earlier version tag or digest, then run the update command above. [Update and recover](updating.md#go-back-to-an-earlier-version) covers the full sequence.

## Add certificates, routing and protection

1. **Get a certificate.** Open **Certificates → Request certificate**. For Cloudflare DNS-01, enter domains, email and an API token scoped to the zone with **Zone Read** and **DNS Edit**, then explicitly accept the CA terms. Aegis handles account registration, validation, issuance and renewal. DNS-01 needs no inbound port 80. [Cloudflare setup](cloudflare.md) covers permissions and prerequisites. Use **Advanced options** for staging/custom CAs or HTTP-01, or **Upload PEM** for an existing certificate and key.
2. **Connect the upstream.** When issuance succeeds, choose **Connect application**, enter the application's reachable HTTP(S) upstream URL and save. Choose **Endpoint type → API** for machine clients, **SSE / streaming API** for streaming services, or **Website** for browser applications. API/SSE use JSON denials and no browser CAPTCHA; policies still control body checks and signatures. In **Applications**, set its exact hostnames, certificate, redirect and header options. Point client DNS and your port mappings/load balancer at Aegis. The upstream's `localhost` would mean the Aegis container itself.
3. **Choose baseline protection.** New installations and upgrades include an editable **Baseline protection** policy with CRS already loaded: Block mode, paranoia level 1, anomaly threshold 5 and a 1 MiB request-body limit. Select it under **Initial protection policy** while adding an application, or assign it from Policies. Bot/flood controls remain off until tuned. Existing applications are not assigned automatically. New applications otherwise start with the Observe baseline. While an application only watches, the dashboard and Applications say that attacks are recorded but not blocked yet and offer **Start blocking**.
4. **Inspect or customize signatures.** In **Rules → Signature sets**, choose **View signatures** for searchable rule IDs, descriptions and metadata. **Apply to policy** configures a new or existing policy with the set selected. In **Policies**, open **Signature protection → Signature exceptions** for guided scoped exceptions or **Browse signatures and exclusions** for global exclusions. New custom policies start with the latest loaded original set, **2 · Standard** sensitivity and **Observe**. Use the Sensitivity slider for presets, or adjust paranoia/inbound values under **Advanced signature tuning** and outbound values under **Body and response inspection**, then assign applications. The section navigation also provides rate scales, address/country pickers and application assignments. For a reusable detection subset, use **Create curated set** in Signature sets before choosing it in a policy. Add custom rule groups and bot/flood settings as needed. Assign a default policy before adding higher-priority CIDR policies. If Aegis is behind a proxy, configure its trusted addresses and client-IP header first.
5. **Review, then enforce.** Check the Dashboard and Audit & requests for matches. Tune exclusions, body limits and rates, then explicitly choose **Block**. Policy Observe caps managed signatures at Observe; Off disables them. Policy assignments replace that application's standalone rule activation and local bot/flood settings.

Replicas check configuration versions every **2 seconds**; compilation/loading can add time for new managed signature configurations. Local bot/flood controls are Off and evidence capture is disabled. The included baseline enforces CRS only after you explicitly assign it. Deleting or editing that baseline is preserved across restarts; upgrades do not overwrite it. A wildcard certificate covers TLS names; proxy routes still require exact configured hostnames.

## Investigate and tune

Open **Dashboard → Live traffic** for the Live page: status first, then the world map, what traffic reaches, the trend, ranked lists and the request log. Switch between **Simple** and **Analyst** for the rules that fired and the full request table; [the Live page guide](dashboard.md#live-page) shows both views and the phone layout. Select a country, your network, an application, an address, a kind or a rule to filter everything together. LAN means private, loopback or link-local client addresses after trusted proxies, or networks marked as [local address objects](address-objects.md#local-network-location). Geo data is downloaded only when enabled; coordinates are approximate.

In **Applications → Open → Recent traffic**, Dashboard or Audit & requests, open any listed request row to inspect its recorded outcome, policy and signature matches. Request-content evidence is opt-in and cannot reconstruct traffic that was not captured. See [request investigation](request-investigation.md), [policy tuning](policies.md) and [evidence privacy](evidence-privacy.md).

If a script of yours opens a new connection for every request and then gets resets or no answer, the client machine can run out of its local TCP ports even while Aegis is healthy and after an Aegis restart; see the connection row in the deployment guide's [troubleshooting](deployment.md#troubleshooting) and [connection admission and container memory](deployment.md#connection-admission-and-container-memory) for what a user sees and which settings control it.

## Enable additional protection and monitoring

Geo controls are under **Policies → Edit → CIDR access and Geo blocking**: download the Country database, choose Geo mode/country behavior and save the policy assigned to the application. [Geo walkthrough](geolocation.md#apply-geo-blocking-to-an-application).

For suspected bots, enable selective self-hosted CAPTCHA in the policy; ordinary below-threshold traffic is not challenged. For replicated flood enforcement, configure **System → Rate-limit state** with an optional shared Redis/Dragonfly endpoint. Local memory remains the default. [Bot verification](bot-protection.md) · [Shared budgets](shared-rate-state.md).

**System → Prometheus metrics** links to the management-only `/metrics` endpoint. A source-restricted Read key can authenticate an HTTPS scraper even with MCP disabled. Scrape every replica. Agents performing live protection changes must first use the [offline impact simulation](agent-access.md#required-simulation-before-live-protection-changes).

## Configure community mitigations

Open **Policies → Edit → Community mitigations**. Enable them and choose the **Official update set** (Recommended or All available) for a following policy, or check **All available mitigations** / individual rules for a pinned selection; review compatibility, then save. Custom policies default off; the shipped baseline enables the 42-rule recommended set, including the technology-scoped multipart and Brotli delivery-path guards. Those two guards observe until **Application technologies** (or the application's own technology labels, set through the management API) names the application's stack (for example `php`), so upload-dependent applications accept benign multipart posts without disabling the guards — list the technology to enforce them. The broad endpoint-containment guards are not in the recommended set; select them individually or choose All available for specific applications. An update never takes community rules away from an existing policy: existing following policies keep All available, and the Recommended set is offered on the Policies page and in agent policy reads with the count of rules that would go in the policy list, the rule list when the policy is opened, and a recorded-traffic preview. Feed URLs/sync remain in **Rules → Rule feeds**. A policy that follows the official feed adopts validated additions, revisions, retirements and withdrawals on sync; retired rules are replaced by their named successor in place, unchecking an official rule in follow mode keeps it deselected across syncs, and pinned selections and custom sources change only on an explicit refresh/save. [Full guide](rule-feeds.md).
