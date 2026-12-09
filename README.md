# Prisma SASE POV Runner

Support and feedback: Asad Raza ( SASE Domain Consultant Palo Alto Networks ) Email: asraza@paloaltonetworks.com

A web app that pushes best-practice POV policy to a customer's Strata Cloud Manager tenant in a few clicks, and
removes it again when the POV ends. It covers **Prisma Access**, **Prisma Browser**, **ADEM** and **Endpoint DLP**,
and gives you a demo script for every feature it configures.

---

## What you need

- A machine with **Docker** (Docker Desktop on Windows/Mac, or Docker Engine on Linux).
- For each POV tenant, a **service account** in Strata Cloud Manager (Identity & Access > Service Accounts) with the
  **Superuser** role on the tenant. You need its **Client ID** and **Client Secret**.

## Start it with Docker

1. Make a folder and get the compose file:

   ```bash
   mkdir -p pov-runner && cd pov-runner
   mkdir -p config runs exports data
   curl -fsSLO https://raw.githubusercontent.com/s-asadraza/prisma-pov-toolkit/main/docker-compose.yml
   ```

   If the repository is private, copy `docker-compose.yml` from GitHub by hand and sign in to the registry first:
   `echo <GitHub token with read:packages> | docker login ghcr.io -u <github-user> --password-stdin`

2. Start it:

   ```bash
   docker compose pull
   docker compose up -d
   ```

3. Open **http://127.0.0.1:8765** and create your sign-in account (username + password, 10+ characters).

That's it. Tenants, sign-in and settings are kept in the `data` folder, run reports in `runs`, Excel files in `exports`.

**Updates are automatic**

The POV Runner updates itself, inside its own container - nothing else to install. Once an hour it checks GitHub; when
there is a newer version it downloads it, checks it (same Python packages, every file compiles, the policy packs
render) and installs it at 03:00 local time when no push or cleanup is running. A server that was switched off
catches up when it starts: an update found in the first 15 minutes installs straight away, before anyone starts
working, and goes directly to the newest version. Tenants, sign-in, saved values, reports and
exports are kept. Until then the button at the top right shows the coming version and offers **Install now**. After an
update, a **What's new** pop-up lists the changes, each marked **New feature**, **Improvement** or **Bug fix** (from
[CHANGELOG.md](CHANGELOG.md)). If a new version ever fails to start, the app falls back to the previous one by itself.

While the repository is private, the check and the download need a read-only GitHub token: create a fine-grained
token with **Contents: Read-only** on this repository only, and add it to `.env` next to `docker-compose.yml`:
`POV_UPDATE_TOKEN=github_pat_...` (then `docker compose up -d`).

Local time is the time zone chosen when the account is created (pre-filled from the browser; change it under
**Account** at the top right). Without a saved one (accounts set by `POV_GUI_USER`), the browser's time zone is used.
Settings in `.env`: `POV_UPDATE_HOUR=3` (hour of the night, local time), `POV_UPDATE_TZ=Asia/Qatar` (fixed time zone
that overrides the account's), `POV_AUTO_UPDATE=off` (only show what is new, update
by hand), `POV_UPDATE_CHECK=0` (no checking at all). A version that needs new Python packages comes as a new image
instead; the GUI then says to run `docker compose pull && docker compose up -d` (or `git pull && docker compose up -d
--build` when you build from the source code).

**Open it to other machines** (for example a lab server): in `docker-compose.yml` change `"127.0.0.1:8765:8765"` to
`"8765:8765"`, run `docker compose up -d`, and browse to `http://<server-ip>:8765`. Anyone who signs in can push
policy to your tenants, so use a strong password.

**Forgot the password?** Delete `data/auth.json` and run `docker compose restart`; the next visit asks you to create
the account again.

**Build it yourself instead of pulling:** clone the repository and run `docker compose up -d --build`.

---

## Use it

Pick the tenant on the left (its previous runs are listed under it), the product at the top, then tick what to push in
the **Policy preview**: groups and policy sections are collapsed - click one to open it, and use its check box to
tick or untick the whole group or section.

### 1. Add the tenant

Under **Tenant**, choose **+ Add a tenant...**, enter a name, the service account **Client ID** and **Client Secret**,
then **Save tenant** and **Test connection**. The TSG ID is read from the Client ID. You can save several tenants and
switch between them; each keeps its own settings.

Instead of typing them, click **Load service account CSV** and pick the CSV that Strata Cloud Manager lets you download
when you create the service account. It fills in the Client ID, Client Secret and TSG ID.

### 2. Pick the product

Use the tabs at the top: **Prisma Browser** (opens first), **Prisma Access**, **ADEM**, **Endpoint DLP**.

### 3. Pick the packs

On the left, click the packs you want (for example *Internet Security* or *Generative AI Governance*). Packs a
selected pack needs are added for you. Every pack follows Palo Alto Networks best practice.

### 4. Review what will be pushed

The **Policy preview** tab lists every rule and object, in the order they will sit on the tenant, grouped by type
(and for Prisma Browser by section: Threat Prevention, Access & Login Control, Generative AI, ...).

- Untick anything you don't want; objects a ticked rule needs stay ticked.
- Click a rule name to see exactly what will be sent.
- **Variables** holds the customer-specific values (sites, URLs, branding, sanctioned apps). Change them to fit the
  customer; they are saved per tenant. The **Private Access** pack (Prisma Browser) uses placeholder addresses for the
  internal web app, the RDP host and the SSH host (`private_web_app_url`, `private_rdp_host`, `private_ssh_host`):
  set them to the customer's hosts before pushing.
- **DLP**: the toolkit creates its own Enterprise DLP data profile, *&lt;suffix&gt;-profile* (credit card or US SSN),
  and uses it in Prisma Access, Prisma Browser and Endpoint DLP. Nothing to pick.
- **Prisma Browser only - Users for all policies** (above the rules): pick a user group or user for every rule, or
  click a rule's **Users** column to change just that rule. Users and groups come from the tenant (Cloud Identity
  Engine).

### 5. Push

| Button | What it does |
|---|---|
| **Check tenant** | Dry run: shows what already exists and what would be created. Changes nothing. |
| **Push** | Creates the policy but leaves it uncommitted (SCM candidate config / Prisma Browser draft). |
| **Push and commit** | Creates the policy and makes it live (SCM push config / Prisma Browser publish). |
| **Overwrite** (tick box) | Replace rules that already exist with the current version, instead of skipping them. |
| **Export Excel** | Download the selected policy as a workbook to review or use as a test checklist. |

Rule names end with a short tenant suffix (for example `Block-QUIC-POV137`), so POV items never clash with the
customer's own configuration.

Watch progress in the **Run log** tab. If anything fails, nothing is committed: the log says what failed and why
(a missing license, a feature not on the tenant, ...). Fix it or untick that rule and push again; items already
created are skipped.

### 6. Demo it

The **Demo script** tab has, for every selected feature, what to open or do and what the customer should see, with
your values filled in. Results show up in Strata Cloud Manager (Log Viewer / Prisma Browser > Events) against the
POV rule names.

### 7. Clean up

**Cleanup** removes everything the selected packs created (rules first, then the objects they used). Choose
**Delete** to leave the removal uncommitted, or **Delete and commit** to make it live. The customer's own
configuration is never touched.

---

## Notes

- **ADEM and Endpoint DLP**: some steps have no public API (ADEM app tests and Self-Serve notifications, Endpoint DLP
  coaching and agent push). These appear as a checklist in the Demo script and Run log to do in Strata Cloud Manager.
- **Prisma Browser**: rules apply to the users you pick (default: all users). After publishing, Prisma Browser can
  take a few minutes to pick up the new policy; reopening the browser applies it immediately.
- Rules target predefined applications and URL categories wherever possible, so reports show the real application.
