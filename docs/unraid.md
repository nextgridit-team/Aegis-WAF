# Aegis on Unraid

> **Not tested on a real Unraid server yet.** The template and these steps have been checked against Docker and an empty PostgreSQL 18 container, not on Unraid itself. Please treat this as a beta guide and report anything that differs at [the Aegis issue tracker](https://github.com/nextgridit-team/Aegis-WAF/issues). The Community Apps template is marked as beta until someone has followed this guide on a real Unraid server.

Aegis runs as two containers on Unraid:

- **Aegis** checks every request before it reaches your apps, handles HTTPS certificates and shows you what it stopped and why.
- **PostgreSQL 18** stores your applications, policies, certificates, accounts and traffic history.

Aegis keeps only two small files in its appdata folder: the encryption key and the first-time setup code. Both containers talk to each other on a private Docker network called `aegis`. The database is never published to your network.

## What you need

- Unraid with Docker and Community Applications.
- About 15 minutes and 1 GB of free memory.
- A long database password. Letters, numbers and symbols all work. Store it in your password manager.
- A router where you can forward ports 80 and 443 for the apps you want to protect. Never forward the dashboard port.

## 1. Make the private network

The two containers need a Docker network of their own so the database is not open to the rest of your home.

The easiest way without a terminal is to install the **Docker Networks** app from Community Apps, open **Docker → Networks**, click **+ Create Network**, and name it `aegis`. If you do not want another app, open the Unraid terminal (the `>_` icon) and run this once instead:

```sh
docker network create aegis
```

Then open **Settings → Docker**, turn on **Advanced View**, and set **Preserve user defined networks** to **Yes**. Docker has to be stopped while you change this setting. It keeps the `aegis` network after an Unraid restart.

## 2. Install the database

In **Apps**, search for `postgresql 18` and install the official PostgreSQL 18 container with these settings:

| Setting | Value |
| --- | --- |
| Name | `aegis-db` |
| Network Type | `aegis` |
| `POSTGRES_USER` | `aegis_waf` |
| `POSTGRES_PASSWORD` | the long password you chose |
| `POSTGRES_DB` | `aegis_waf` |
| Port 5432 | remove this entry. Aegis reaches the database over the private network and does not need it published |

Click **Apply** and wait until the container shows as started. Remember where its appdata folder is: you back it up together with Aegis later.

## 3. Install Aegis

In **Apps**, search for `aegis-waf` and install it with these settings:

| Setting | Value |
| --- | --- |
| Network Type | `aegis` |
| Database host | `aegis-db` |
| Database password | the same password you chose for PostgreSQL |
| Database name, Database user, Database port | leave the defaults (`aegis_waf`, `aegis_waf`, `5432`) |
| Dashboard HTTPS | leave on `auto` |
| Appdata | leave the default `/mnt/user/appdata/aegis-waf` |
| Dashboard port | `9090`, or another free port if 9090 is already used |
| HTTPS port | `18443`, or another free port if 18443 is already used |
| HTTP port | `1880`, or another free port if 1880 is already used |

Click **Apply** and wait until the container shows as started. The template already runs Aegis as Unraid's usual user (99:100), with a read-only root file system, no extra capabilities and no privileged mode.

## 4. First sign-in

1. Click the Aegis icon and choose **WebUI**, or open `https://<your-server-address>:9090/` in a browser. The browser shows a certificate warning because Aegis made its own certificate. Accept the warning once to reach the setup page. You can check the certificate fingerprint against the Aegis container log and replace the certificate later.
2. Open the setup code file. In a file manager on another computer, open the Unraid `appdata` share and read `aegis-waf/bootstrap_secret` (for example `\\tower\appdata\aegis-waf\bootstrap_secret`). The code is also readable by Aegis's own user in `/config/bootstrap_secret`.
3. Enter the setup code, choose an administrator name and a unique password of 14–72 bytes, and create the account. The setup code only works while there is no administrator; keep the file somewhere safe as part of your backup, but it cannot reset a forgotten password.
4. Sign out and sign in again to check that the browser stays signed in.

The setup screen asks for the setup code, an administrator name and a password of 14–72 bytes:

![First-start setup screen with the Setup code, Username and Password fields](screenshots/first-start/setup-1440-light.png)

[Dark theme](screenshots/first-start/setup-1440-dark.png) · [390 px](screenshots/first-start/setup-390-light.png) · [390 px dark](screenshots/first-start/setup-390-dark.png)

After signing in, a new installation has no application yet. The dashboard then shows one next step, **Add your first application**:

![First dashboard with Add your first application and the three setup steps](screenshots/first-start/dashboard-1440-light.png)

[Dark theme](screenshots/first-start/dashboard-1440-dark.png) · [390 px](screenshots/first-start/dashboard-390-light.png) · [390 px dark](screenshots/first-start/dashboard-390-dark.png)

To replace the self-signed certificate, upload a certificate that covers the name or IP address you use for the dashboard under **Certificates** in the dashboard. A matching certificate takes over on the next connection. See [HTTPS for the dashboard](deployment.md#remote-https-management).

## 5. Protect your first application

1. **Forward ports on your router.** Forward TCP port 80 to your Unraid server's HTTP port (`1880` by default) and TCP port 443 to its HTTPS port (`18443` by default). Never forward the dashboard port (`9090`). Aegis sends HTTP visitors to HTTPS on the standard port 443, so forwarding 443 to `18443` keeps that redirect working for visitors.
2. **Point a name at your server.** Create a DNS name such as `app.example.com` that points at your router's public address. A dynamic DNS provider works when your address changes.
3. **Get a certificate.** In the dashboard open **Certificates → Request certificate** and follow the form. Cloudflare DNS-01 needs no inbound port 80; HTTP-01 needs port 80 to reach Aegis. If you have an existing certificate and key, use **Upload PEM** instead. See [Add certificates, routing and protection](getting-started.md#add-certificates-routing-and-protection).
4. **Add the application.** Open **Applications** and add an application. Use your DNS name in **Hostnames**, choose the certificate, and enter the upstream address your app answers on. If the app runs in another Docker container on Unraid's bridge network, use the Unraid server's address and the port you published for that app (for example `http://192.0.2.10:8081` in these documentation examples). Do not use `localhost`: inside the Aegis container it means Aegis itself. If the app is on the `aegis` network, use its container name and internal port. Leave **Initial protection policy** at **Baseline protection (Observe)** so it records matches without blocking, then save.
5. **Watch first, then block.** Open the application's traffic page and check that ordinary visitors get through and attacks are recorded. When the list looks right, switch the policy from Observe to Block. See [Guides](README.md) for policies, signatures and tuning.

Each application appears on the **Applications** page with the certificate it uses and its protection state:

![Applications overview with routing, TLS, protection and attention items, using synthetic fixture data](screenshots/applications-overview.png)

Visitors reach Aegis directly through the published HTTP and HTTPS ports, so Aegis records their own addresses in request logs. Do not put another reverse proxy in front of Aegis unless you configure that proxy as a trusted address; otherwise the log shows the proxy's address instead. See [Headers and client identity](headers-and-cidrs.md).

## 6. Update

Back up first, as described in the next section. An update can change the database layout, and going back to an older version needs the backup.

1. On the Unraid **Docker** tab, click **Update** beside `aegis-waf` when it offers a newer image. The template follows `latest`, so you get every new feature and security fix as soon as it has passed the tests. If you would rather have finished releases only, see [Choose finished releases](#choose-finished-releases) below.
2. Wait for the container to start and check that you can sign in and that your applications still work.
3. Leave the database container running. Do not move PostgreSQL to a different major version without taking a backup first.

Nothing updates itself. If you have automatic updates enabled for other containers, keep Aegis and its database out of that schedule or review the backup first. More detail is in [Update and recover](updating.md).

### Choose finished releases

The image is set in the template's **Repository** field (turn on **Advanced View** to see it). Besides `latest` you can use:

- `ghcr.io/nextgridit-team/aegis-waf:stable`, which moves only when a finished release comes out;
- a version such as `ghcr.io/nextgridit-team/aegis-waf:v1.1.0`, which never changes by itself.

Unraid needs **v1.1.0 or newer**; v1.0 does not know the template's database settings. Decide before the first start, or change only to a version that is newer than the one you run: an older version cannot open a database that a newer one has already changed.

## 7. Backup and restore

Always back up these two things together and keep them private:

- the Aegis folder `/mnt/user/appdata/aegis-waf`, which holds the encryption key and setup code;
- the PostgreSQL 18 container's appdata folder, which holds the database.

The key in the Aegis folder unlocks saved certificates and saved credentials in the database. Restoring the database without that key leaves them unreadable, and Aegis refuses to create a new key over existing encrypted data. Restoring the key without the database loses the configuration it protects.

On Unraid, without a terminal:

1. On the **Docker** tab, stop `aegis-waf` and then `aegis-db` so the database files are not changing while you copy them.
2. Copy the `aegis-waf` folder and the PostgreSQL container's appdata folder to another disk, a USB drive or another server.
3. Start `aegis-db` and then `aegis-waf` again.

You can use the Community Apps **Appdata Backup** app for this, but make sure it stops both containers before copying and that it keeps both folders together. A copy taken while PostgreSQL is still running may not restore.

To restore, stop both containers, put both folders back in their appdata places, start the database and then Aegis, and sign in. The [deployment backup guide](deployment.md#backups-and-recovery) explains the same pairing for other installations.

## 8. Remove

To remove Aegis but keep the data for later, stop and remove both containers on the **Docker** tab and keep both appdata folders. Keep the `aegis` network if you plan to install again with the same settings.

To remove Aegis and delete everything:

1. Back up first if there is anything you may want again.
2. Stop and remove `aegis-waf` and `aegis-db` on the **Docker** tab.
3. Delete their appdata folders, including `/mnt/user/appdata/aegis-waf` and the PostgreSQL container's folder. This deletes applications, certificates, accounts and traffic history and cannot be undone without a backup.
4. Remove the `aegis` network with the **Docker Networks** app or with `docker network rm aegis` in the Unraid terminal.

## More information

- [Deployment and operations](deployment.md)
- [Guided setup](getting-started.md)
- [Update and recover](updating.md)
- [Certificates](certificates.md)
- [Report a problem](https://github.com/nextgridit-team/Aegis-WAF/issues)
