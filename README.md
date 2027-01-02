# Aegis WAF

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/banner-dark.png">
  <img src="docs/graphics/banner-light.png" alt="Aegis WAF, the free, self-hosted web firewall your AI agent can run. Attacks stop at the shield while visitors pass through to your applications." width="100%">
</picture>

**Aegis stands between the internet and the websites and apps you run yourself. Visitors get in. Attacks are stopped.**

[![Release](https://img.shields.io/github/v/release/nextgridit-team/Aegis-WAF?include_prereleases)](https://github.com/nextgridit-team/Aegis-WAF/releases)
[![Build and publish](https://github.com/nextgridit-team/Aegis-WAF/actions/workflows/image.yml/badge.svg?branch=main)](https://github.com/nextgridit-team/Aegis-WAF/actions/workflows/image.yml)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-167565)](LICENSE)

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh
```

Installed in about 18 seconds: the median of ten fresh installs on a fast desktop, with Docker already installed and the download included. Slower computers and connections take longer.

Downloads the newest build into `~/aegis-waf`, creates the keys, starts Aegis and shows the dashboard address and setup code. [Options, updating and removing](docs/getting-started.md#install-with-the-script)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/demo-clip-dark.gif">
  <img src="docs/graphics/demo-clip-light.gif" alt="A short clip of a running Aegis. A visitor opens the Example Shop application and sees its page. A request to the same address with the test query ?test=&lt;script&gt;alert(1)&lt;/script&gt; gets the Aegis block page, Request blocked. The dashboard's Live traffic page then shows the stopped request, marked Blocked, with the reason Script injection and the rule that matched." width="100%">
</picture>

_A visitor opens the made-up Example Shop. An address with the test request `?test=<script>alert(1)</script>` gets the block page instead, and the Live traffic page shows the stopped request and why. About 12 seconds, no sound, repeats. Recorded from a fresh installation with made-up data; [still picture](docs/graphics/demo-clip-poster.png) · [how it is recorded](docs/graphics/README.md#demo-clip)._

[Get started](#getting-started) · [See it](#see-it) · [How well it works](#how-well-it-works) · [Is it right for you?](#is-aegis-right-for-you) · [Guides](docs/README.md) · [Get help](#help-and-feedback)

## What is it?

If you run something at home or at work that people can open in a browser, such as a photo library, a shop or a company tool, strangers will test it for weak spots. Most of them are automated programs that never stop trying.

A **web application firewall** (WAF) is the guard at the door. It looks at every request before your app sees it, and turns away the ones that look like an attack.

Aegis is free, open source and runs on your own machine. You manage it in your browser.

## What you get

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/features-dark.png">
  <img src="docs/graphics/features-light.png" alt="Six things Aegis does. Stops known attacks: uses the well-known OWASP attack rules, plus any you add yourself. Decides who gets in: allow or refuse by country or address, or ask people to sign in first. Slows floods and bots: set a limit on requests, and give suspicious visitors a quick human check. Takes care of HTTPS: gets free certificates and renews them for you. Shows what happened: a live view of who came, what was stopped, and why. Stays yours: runs on your own machine, with no tracking and no paid extras." width="100%">
</picture>

Want the details? See [all features and how they work](docs/features.md).

### Put a login in front of your apps

Some apps have a weak login, or none at all. Aegis can ask people to sign in **before** they reach the app. You don't have to change the app.

- **Use the accounts you already have**: Authentik, Microsoft Entra ID, Google, or any other service that supports OpenID Connect (OIDC). OpenLDAP and Active Directory work too.
- **Choose who gets in**, app by app: only certain groups, or everyone who can sign in. With Google, "everyone" can mean any Google account, so limit it there first.
- **Multi-factor login** comes from your sign-in service, if it uses OIDC.
- **Stay in control**: see who is signed in, and end a session at any time. If the sign-in service is down, nobody new gets in.

![The Application access page: the customer portal requires sign-in through the company's own sign-in service, for two groups. The other apps are public.](docs/screenshots/application-access.png)

The app needs to use HTTPS. The login covers the whole app. You can leave out single paths that must work without one, such as a webhook or a health check; Aegis still checks those requests for attacks. An app keeps its own login too. If that login uses the same sign-in service, people usually don't have to enter their password again. [Set up a login](docs/application-access.md). For Authentik, step by step: [Put applications behind an Authentik login](docs/authentik.md).

### Your AI agent can help run it

Looking after a firewall takes time. If you use an AI agent, you can let it do the watching. It has to test a change to your protection before that change goes live, you decide what it may do, and everything it changes is recorded. **This is optional**: Aegis works fully without AI, and has none built in.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/agent-loop-dark.png">
  <img src="docs/graphics/agent-loop-light.png" alt="Your AI agent sees an attack, tests a fix in a dry run, applies it and checks the result. If something is wrong, it goes back to the last version. Untested protection changes are refused, and every change is recorded with who made it. It works with your own agent, through MCP." width="100%">
</picture>

[Connect your agent](docs/agent-access.md)

<a id="screenshots"></a>

## See it

![The Aegis live page: a clear message about what is happening now, a world map of where traffic comes from, and the apps it reaches](docs/screenshots/live-page/live-page-top-1440-light.png)

_The live page, with made-up traffic. It starts with one sentence that tells you whether everything is all right. [More screenshots](docs/screenshots/README.md#gallery)._

<a id="quickstart"></a>
<a id="deploy-with-docker-compose"></a>

## Getting started

> [!NOTE]
> This page describes the newest build, `latest`, which has features that are not in the newest finished release yet. For the newest finished release, read [the newest release](https://github.com/nextgridit-team/Aegis-WAF/releases/latest).

You need a computer or server with [Docker](https://docs.docker.com/get-started/get-docker/), a Proxmox VE host, or a Kubernetes, OKD or OpenShift cluster. Run this in a terminal:

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh
```

It checks your computer and its ports, downloads one version into `~/aegis-waf`, creates the keys, starts Aegis and shows the dashboard address and setup code. Pass `--version stable` to install the newest finished release, or `--version v1.0.0` to stay on a version; a release without automatic HTTPS installs with the dashboard on this computer only. [Read the script first](install.sh) · [Options, updating and removing](docs/getting-started.md#install-with-the-script)

It uses Docker whenever Docker is available, except on a Proxmox VE host, where it puts Aegis in its own new container instead of installing Docker on the host. To install into a cluster instead, use the same line with `--target kubernetes`, `--target okd` or `--target openshift`; the script checks the cluster, asks before changing anything and keeps the dashboard private for `port-forward`. [Cluster installation](docs/getting-started.md#install-into-a-cluster).

The Docker dashboard opens from another computer on the same network, over HTTPS. It is never published on a public address; a computer with only a public address keeps it on localhost and shows how to reach it with a secure tunnel.

> [!WARNING]
> Never put the dashboard on the public internet. [Set up HTTPS for it](docs/deployment.md#remote-https-management) before opening it from a computer outside your own network.

<details>
<summary><b>Install manually instead (uses Git and Python)</b></summary>

You also need [Git](https://git-scm.com/downloads) and [Python 3](https://www.python.org/downloads/). Run the commands in a terminal.

**1. Download Aegis and create its passwords.**

```sh
git clone https://github.com/nextgridit-team/Aegis-WAF.git
cd Aegis-WAF
python3 scripts/bootstrap-secrets.py
```

This makes a folder called `secrets`. Keep a copy somewhere safe: you need it to restore a backup.

**2. Start it.**

```sh
docker compose up -d --wait
```

If it says a port is already in use, another program is using port 80 or 443. You can try Aegis on other ports:

```sh
HTTP_PUBLISH=127.0.0.1:18080 HTTPS_PUBLISH=127.0.0.1:18443 docker compose up -d --wait
```

To protect real apps, Aegis needs ports 80 and 443. [Change ports](docs/deployment.md#listener-mappings).

**3. Open the dashboard.** Show your setup code:

```sh
cat secrets/bootstrap_secret
```

Open **http://localhost:9090** on the same computer, enter the code and create your account.

> [!WARNING]
> Never put the dashboard on the public internet. To open it from another computer, [set up HTTPS for it](docs/deployment.md#remote-https-management) first.

</details>

<details>
<summary><b>Use Kubernetes, OKD or OpenShift instead</b></summary>

Use the same line with the target for your cluster:

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh -s -- --target kubernetes
```

For OKD or OpenShift, use `--target okd` or `--target openshift`. The script reads the current `kubectl` or `oc` context, checks the cluster's API groups, shows the cluster name, context and namespace, and asks before it changes anything (`--yes` skips the question). It then creates the namespace and keys, installs the files for your version, waits until Aegis is ready and shows the private `port-forward` command for the dashboard. These files are new and experimental. [Cluster installation](docs/getting-started.md#install-into-a-cluster) · [Public address, updates and storage](docs/kubernetes.md).

**Manually, with Git and Python:** first run step 1 of the manual instructions above, then follow the part for your cluster.

**Kubernetes**

```sh
kubectl create namespace aegis-waf
kubectl -n aegis-waf create secret generic aegis-waf-secrets --from-file=secrets/
kubectl apply -k deploy/kubernetes
kubectl -n aegis-waf rollout status deployment/aegis-waf
```

Then make the dashboard available on your computer, and leave this running:

```sh
kubectl -n aegis-waf port-forward deployment/aegis-waf 9090:9090
```

**OKD or OpenShift**

```sh
oc new-project aegis-waf
oc create secret generic aegis-waf-secrets --from-file=secrets/
oc apply -k deploy/okd
oc rollout status deployment/aegis-waf
```

Then make the dashboard available on your computer, and leave this running:

```sh
oc port-forward deployment/aegis-waf 9090:9090
```

Then continue with step 3 of the manual instructions.

</details>

<details>
<summary><b>Install with Portainer</b></summary>

In Portainer, open **Settings**, find **App Templates**, and add this list address:

```text
https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/portainer-template.json
```

Click **Save application settings**, open your environment's **App Templates**, choose **Aegis WAF**, enter a database password and deploy. Aegis creates its key and setup code in its `/config` volume. [Portainer guide](docs/portainer.md).

</details>

<details>
<summary><b>Use a Raspberry Pi or a Mac</b></summary>

The same commands work on 64-bit ARM (`linux/arm64`): Raspberry Pi 5 with a 64-bit system has been measured, while Raspberry Pi 4 with a 64-bit system and Macs with Apple silicon through Docker are still experimental because they have not been tried yet. A Raspberry Pi 5 used about 210 MiB of memory for Aegis and PostgreSQL together; allow at least 1 GB of free memory. [Measured results and conditions](docs/deployment.md#raspberry-pi-and-64-bit-arm).

</details>

<details>
<summary><b>Use Unraid instead</b></summary>

On Unraid, install PostgreSQL 18 first and then Aegis from **Community Apps**. Click **WebUI** to open the dashboard over HTTPS. [Unraid template and guide](docs/unraid.md). The guide is marked beta because nobody has followed it on a real Unraid server yet.

</details>

<details>
<summary><b>Use Proxmox VE instead</b></summary>

On a Proxmox VE host the same line asks once and creates a new unprivileged container for Aegis, installs Docker inside it and runs the installer there. Nothing is installed on the host itself and its settings do not change. [Proxmox VE guide](docs/proxmox.md). The guide says "not yet tested on a real host" until someone has run it on a real Proxmox VE host.

</details>

## Protect your first app

1. **Add a certificate**, so visitors get a secure connection. In **Certificates**, request a free one or upload your own. [Help with certificates](docs/certificates.md).
2. **Add your app.** In **Applications**, enter its web address and where it runs now, then choose **Test upstream**. Don't use `localhost` here: it would point at Aegis itself. [Help with connecting](docs/upstreams.md).
3. **Send visitors to Aegis.** Change your app's DNS record so its name points to Aegis.
4. **Watch, then block.** New apps start by watching. Use your app as normal for a few days, check that nothing harmless was flagged, then choose **Start blocking**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/states-dark.png">
  <img src="docs/graphics/states-light.png" alt="Watch first, then block. Not protected: requests are not checked for attacks. Choose Start watching to move to Watching: attacks are recorded but still get in, so look for false alarms. Choose Start blocking to move to Protected: attacks are recorded and stopped. Two other states: Partly protected means only some visitors are checked, and Off means the app is switched off in Aegis." width="100%">
</picture>

To try it, add `?test=<script>alert(1)</script>` to your app's address. Once the app is protected, you get the Aegis block page. [The full setup guide](docs/getting-started.md).

<a id="performance-and-protection-at-a-glance"></a>

## How well it works

We publish our test results, including where we fall short.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/results-dark.png">
  <img src="docs/graphics/results-light.png" alt="What gets stopped, and what gets stopped by mistake. Attacks stopped: 674 of 675, 99.9%, goal 90% or more. Harmless tests stopped: 7 of 141, 5.0%, goal 5% or less. Everyday requests stopped: 41 of 1,247, 3.3%, goal 3% or less, not met yet. Default protection, tested December 30, 2026 with GoTestWAF and our own set of everyday requests." width="100%">
</picture>

About 3 in 100 everyday requests in our test were stopped by mistake. That is why new apps start by watching: you see the false alarms first and can allow them before anything is blocked.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/speed-dark.png">
  <img src="docs/graphics/speed-light.png" alt="Time for one small request, shorter is better. Straight to the app without Aegis: 0.83 milliseconds, 19,207 requests a second. Through Aegis with no attack rules: 1.76 milliseconds, 9,087 requests a second. Through Aegis with attack rules on: 1.76 milliseconds, 9,043 requests a second. One test on one PC, December 30, 2026." width="100%">
</picture>

These are results from a lab, not a promise. We also use these tests to improve Aegis, so expect real attackers to be harder to stop. [The exact numbers and how to repeat the tests](docs/benchmarks.md#readme-results) · [Compared with other tools](docs/proxy-comparison.md)

## Is Aegis right for you?

**Yes, if** you host your own apps at home or in a small team, can run Docker, and want to see and control who reaches them.

**Probably not, if** you need protection against attacks big enough to fill your internet connection, a worldwide network that speeds up your site, or a service that someone else runs for you.

No firewall catches everything. Keep your apps up to date and use strong passwords too. [What Aegis does not do](docs/limitations.md) · [How its own security works](docs/security.md)

<a id="project-status-and-releases"></a>

## Where the project stands

Aegis is young and under active development. The [newest finished release](https://github.com/nextgridit-team/Aegis-WAF/releases/latest) is ready to use, but the newest build keeps changing: ready to try, but expect changes.

- **The one-line install follows `latest`**, so updating gives you the newest build. To stay on the newest finished release or a version you choose, see [how to choose an image tag](docs/getting-started.md#choose-an-image-tag-and-update).
- **Before you update**, [make a backup](docs/deployment.md#backups-and-recovery) and read the [release notes](https://github.com/nextgridit-team/Aegis-WAF/releases). Aegis never updates itself.

[What changed](CHANGELOG.md) · [What is planned next](https://github.com/nextgridit-team/Aegis-WAF/milestones)

<a id="support-security-and-contributions"></a>

## Help and feedback

- **Something unclear or broken?** [Open an issue](https://github.com/nextgridit-team/Aegis-WAF/issues). "I got stuck at step 2" is useful feedback too. Leave out passwords and keys.
- **A word you don't know?** Look in the [glossary](docs/glossary.md), or choose **?** in the dashboard.
- **Found a security problem?** Please [report it privately](SECURITY.md), not in an issue.
- **Want to help?** You can [share a rule](CONTRIBUTING.md) or [work on the code](docs/development.md).
- **Want someone to set it up for you?** [NextGridIT](https://www.nextgridit.com/contact/), the company behind Aegis, does that as paid work.

All guides are in the [documentation index](docs/README.md). Project page: [nextgridit.com](https://www.nextgridit.com/products/aegis-waf/).

## License

Aegis is free and open source under the [GNU Affero General Public License v3.0](LICENSE).

- **Use it freely**, at home or at work, for as many applications as you like. Running it in front of your applications does not affect their license.
- **Keep the credit.** Copies and modified versions keep the [copyright and credit notice](NOTICE.md).
- **Share your changes.** If you distribute a modified version, or let others use one over a network, offer them its source code under the same license.
- **Need other terms**, for example to put Aegis into a closed product? [Contact NextGridIT](https://www.nextgridit.com/contact/) about a commercial license.

This is a summary; the license and the notice are what count. The [community rules](rules/community/LICENSE) and the [agent skill](skills/aegis-waf/LICENSE) are MIT licensed, and earlier versions that were published under MIT stay available under it. Dependencies retain their own licenses; [third-party notices](third_party_licenses/) ship in the image under `/usr/share/licenses/aegis`.
