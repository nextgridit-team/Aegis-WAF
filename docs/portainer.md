# Aegis on Portainer

Aegis can be installed from a template in Portainer. Portainer starts Aegis and its PostgreSQL 18 database together as one stack, so there is nothing to run in a terminal.

- **Aegis** checks every request before it reaches your apps, handles HTTPS certificates and shows you what it stopped and why.
- **PostgreSQL 18** stores your applications, policies, certificates, accounts and traffic history.

The template is `portainer-template.json` in this repository. It installs the stack from `deploy/portainer/compose.yaml`. Aegis keeps only two small files in its `/config` volume: the encryption key and the first-time setup code. Both containers talk to each other on a private Docker network, and the database is never published outside it.

## What you need

- Portainer with a Docker environment.
- About 15 minutes and 1 GB of free memory.
- A long database password. Letters, numbers and symbols all work. Store it in your password manager; `openssl rand -hex 32` makes a good one.
- A router where you can forward ports 80 and 443 for the apps you want to protect. Never forward the dashboard port.

## 1. Add the template list

In Portainer, open **Settings**, find the **App Templates** section, and paste this address into the **URL** field:

```text
https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/portainer-template.json
```

Click **Save application settings**. Once Aegis is in the community template list from [Lissy93/portainer-templates](https://github.com/Lissy93/portainer-templates), you can use that list instead.

## 2. Install Aegis

1. Open your environment's **App Templates** page and choose **Aegis WAF**.
2. Leave the stack name as `aegis-waf` or choose your own.
3. Enter the **Database password** you chose. The stack refuses to start without it and shows a clear message.
4. The three port fields default to `80`, `443` and `9090`. Change them if something else on the server already uses those ports.
5. Click **Deploy the stack** and wait for the stack's status to become running.

Portainer starts Aegis with the same protection as the normal Compose installation: no privileged mode, a read-only root file system, no added Linux capabilities, no new privileges, and the database is not published to your network. Both containers restart unless you stop them. Their data is kept in two named Docker volumes, so updating or restarting the stack keeps your settings, accounts and certificates.

## 3. First sign-in

1. Open `https://<your-server-address>:9090/` in a browser, using your dashboard port if you changed it. The browser shows a certificate warning because Aegis made its own certificate; accept the warning once to reach the setup page. You can check the certificate fingerprint in the Aegis container log and replace the certificate later.
2. Find the setup code inside Portainer:
   - Open **Containers** and click the Aegis container. Its name is your stack name followed by `app-1` (for example `aegis-waf-app-1`).
   - Click **Console**, choose `/bin/sh` under **Command**, and click **Connect**.
   - Run `cat /config/bootstrap_secret` and copy the code it prints.
3. Enter the setup code, choose an administrator name and a unique password of 14–72 bytes, and create the account. The setup code only works while there is no administrator; keep it as part of your backup, but it cannot reset a forgotten password.
4. Sign out and sign in again to check that the browser stays signed in.

To replace the self-signed certificate, upload a certificate that covers the name or IP address you use for the dashboard under **Certificates** in the dashboard. A matching certificate takes over on the next connection. See [HTTPS for the dashboard](deployment.md#remote-https-management).

## 4. Protect your first application

1. **Forward ports on your router.** Forward TCP port 80 to the HTTP port you chose (`80` by default) and TCP port 443 to the HTTPS port (`443` by default). Never forward the dashboard port (`9090`). Aegis sends HTTP visitors on to HTTPS on the standard port 443, so forwarding 443 to the HTTPS port keeps that redirect working for visitors.
2. **Point a name at your server.** Create a DNS name such as `app.example.com` that points at your router's public address. A dynamic DNS provider works when your address changes.
3. **Get a certificate.** In the dashboard open **Certificates → Request certificate** and follow the form. Cloudflare DNS-01 needs no inbound port 80; HTTP-01 needs port 80 to reach Aegis. If you have an existing certificate and key, use **Upload PEM** instead. See [Add certificates, routing and protection](getting-started.md#add-certificates-routing-and-protection).
4. **Add the application.** Open **Applications** and add an application. Use your DNS name in **Hostnames**, choose the certificate, and enter the upstream address your app answers on. If the app runs in another Docker container in the same Portainer environment, use the server's address and the port you published for that app (for example `http://192.0.2.10:8081` in these documentation examples). Do not use `localhost`: inside the Aegis container it means Aegis itself. Leave **Initial protection policy** at **Baseline protection (Observe)** so it records matches without blocking, then save.
5. **Watch first, then block.** Open the application's traffic page and check that ordinary visitors get through and attacks are recorded. When the list looks right, switch the policy from Observe to Block. See [Guides](README.md) for policies, signatures and tuning.

Visitors reach Aegis directly through the published HTTP and HTTPS ports, so Aegis records their own addresses in request logs. Do not put another reverse proxy in front of Aegis unless you configure that proxy as a trusted address; otherwise the log shows the proxy's address instead. See [Headers and client identity](headers-and-cidrs.md).

## 5. Update

Back up first, as described in the next section. An update can change the database layout, and going back to an older version needs the backup.

1. In Portainer open **Stacks**, select `aegis-waf`, open the **Editor** tab, and click **Update the stack**.
2. Wait for the stack to start again and check that you can sign in and that your applications still work.
3. Leave the database container running. Do not move PostgreSQL to a different major version without taking a backup first.

The stack file uses `pull_policy: always`, so updating the stack downloads the newest `latest` image. The template follows `latest`, so you get every new feature and security fix as soon as it has passed the tests. If you would rather have finished releases only, see [Choose finished releases](#choose-finished-releases) below. Nothing updates itself; if you enable automatic updates for other containers, keep Aegis and its database out of that schedule or review the backup first. More detail is in [Update and recover](updating.md).

### Choose finished releases

To use a finished release instead of `latest`, open **Stacks**, select `aegis-waf`, and open the stack editor. Change the `image` line for the `app` service from:

```yaml
image: ghcr.io/nextgridit-team/aegis-waf:latest
```

to `ghcr.io/nextgridit-team/aegis-waf:stable` (which moves only when a finished release comes out), or to a version such as `ghcr.io/nextgridit-team/aegis-waf:v1.1.0` (which never changes by itself). Click **Update the stack**.

Use **v1.1.0 or newer**; v1.0 does not know these database settings. Decide before the first start, or change only to a version that is newer than the one you run: an older version cannot open a database that a newer one has already changed.

## 6. Backup and restore

Always back up these two things together and keep them private:

- the `aegis-config` named volume, which holds the encryption key and setup code;
- the `postgres-data` named volume, which holds the database.

Portainer prefixes both with the stack name, for example `aegis-waf_aegis-config` and `aegis-waf_postgres-data`. The key in the Aegis volume unlocks saved certificates and saved credentials in the database. Restoring the database without that key leaves them unreadable, and Aegis refuses to create a new key over existing encrypted data. Restoring the key without the database loses the configuration it protects.

Stop the stack before copying the volumes so the database files are not changing, copy both volumes to another disk or server, then start the stack again. Use your usual backup tool; a copy taken while PostgreSQL is still running may not restore.

To restore, stop the stack, put both volumes back in their places, start the stack, and sign in. The [deployment backup guide](deployment.md#backups-and-recovery) explains the same pairing for other installations.

## 7. Remove

To remove Aegis but keep the data for later, delete the stack in Portainer without removing its volumes.

To remove Aegis and delete everything:

1. Back up first if there is anything you may want again.
2. In Portainer open **Stacks**, select `aegis-waf`, choose **Delete this stack** and confirm **Remove**. This removes the containers; the two data volumes stay.
3. Open **Volumes** and remove `aegis-waf_aegis-config` and `aegis-waf_postgres-data` (Portainer prefixes them with the stack name). This deletes applications, certificates, accounts and traffic history and cannot be undone without a backup.

## More information

- [Deployment and operations](deployment.md)
- [Guided setup](getting-started.md)
- [Update and recover](updating.md)
- [Certificates](certificates.md)
- [Report a problem](https://github.com/nextgridit-team/Aegis-WAF/issues)
