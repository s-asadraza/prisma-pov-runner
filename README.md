# Prisma SASE POV Toolkit

POV policy toolkit for Prisma Access, Prisma Browser, ADEM and Endpoint DLP.
Support and feedback: Asad Raza ( SASE Domain Consultant Palo Alto Networks ) Email: asraza@paloaltonetworks.com

Push best-practice demo policy to a POV tenant from reusable YAML packs. Two separate tools share
one engine and one tenants file, plus a local web GUI.

| Tool | Talks to | Writes to | Deploys with |
|---|---|---|---|
| `prisma_access.py` | SCM configuration API | SCM folder (security/decryption rulebase, profiles, objects) | Push config |
| `prisma_browser.py` | Prisma Browser management API | Prisma Browser apps + Sign-in, Access & Data, Security, Customization rulebases | Publish draft |
| `gui.py` | both, via the tools above | — | — |

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp tenants.example.yaml tenants.yaml           # add your POV tenant
export ACME_SCM_SECRET='...'

python gui.py                                   # GUI at http://127.0.0.1:8765

# or the CLIs
python prisma_access.py  test  -t acme-pov
python prisma_access.py  apply -t acme-pov -u all --push
python prisma_browser.py test  -t acme-pov
python prisma_browser.py apply -t acme-pov -u all            # publishes the draft
python prisma_browser.py apply -t acme-pov -u security --mode disabled --no-publish
```

Commands (both tools): `list`, `show <pack>`, `plan [--check] [--output json]`, `export --file x.xlsx`,
`test`, `apply`, `cleanup`, plus `push` (Prisma Access) or `publish` (Prisma Browser).

### Object names

Every object and rule is named `...-<suffix>`. The suffix defaults to **POV + the last 3 characters of the
tenant's TSG ID** (TSG 1100487137 -> `Block-QUIC-POV137`), so POV items are unique to the tenant and can't
collide with the customer's own objects. Cleanup also removes items still named the older way
(`POV137-Block-QUIC`). Override it with the `prefix` variable (GUI Variables tab,
`--var prefix=ACME`, or `variables: {prefix: ACME}` in tenants.yaml). Cleanup finds items by name, so run it
with the same suffix the items were created with.

### Push vs Push and commit (GUI)

- **Push** creates the ticked policies on the tenant but does not commit: Prisma Access changes wait as
  pending changes in the SCM candidate config, Prisma Browser rules wait in the draft. Nothing goes live.
- **Push and commit** creates them and then commits: SCM Push Config to the deployments of the chosen
  folder, or publishing the Prisma Browser draft. Items already on the tenant are reused, so it also
  commits an earlier Push.

On the CLI the same choice is `apply` vs `apply --push` (Prisma Access) and `apply --no-publish` vs
`apply` (Prisma Browser).

### Push only some rules

GUI: in **Policy preview**, untick rules (or whole groups); *Select all / None / Rules only* help. Objects a
picked rule needs (profile groups, URL profiles, custom categories, tags, demo apps) are added automatically
and marked **required**. CLI: `--only` with names, comma separated, `*` wildcards:

```bash
python prisma_access.py  apply -t acme-pov -u all --only DLP-Exfil-Channels-POV137 --push
python prisma_browser.py apply -t acme-pov -u all --only "PAB-GenAI-*,PAB-Sec-Network-POV137"
python prisma_access.py  cleanup -t acme-pov -u all --only Block-QUIC-POV137   # deletes only that rule
```

A partial Prisma Access push re-orders all POV rules already on the tenant, so a single rule never lands
above the rules it belongs below. `cleanup --only` deletes exactly the picked items and keeps objects
they use.

### Who a Prisma Browser rule applies to

The Prisma Browser tab shows the **sign-in identity**: the Cloud Identity Engine directory Prisma Browser
users sign in with, how many groups and users are synced to Prisma Browser, and the authentication profiles
defined in SCM. No API reports which profile Prisma Browser uses, so the directory is worked out by matching
Prisma Browser's synced groups against the CIE directories.

**Users for all policies** (dropdown above the rules) sets one user group or user on every rule; its last option picks
several, or searches every user on large tenants. After that, click a rule's Users column to change just that rule
(nothing ticked = all users). Users and groups are read page by page, so tenants with many thousands work. Only groups and users synced to Prisma Browser can be used (Prisma Browser > Users > User Groups);
other groups in the same directory are listed greyed out. Picks are saved per tenant as the
`pab_scope_default` and `pab_rule_scopes` variables and written into each rule's scope on push. Use **Overwrite** to apply them to
rules that already exist.

Every `apply` writes `runs/<tenant>-<product>-<timestamp>.md` with what was created and a demo script.

## Packs

Prisma Access (`packs/prisma-access/`): baseline, internet-security, decryption, dlp, genai, ztna.

Prisma Browser (`packs/prisma-browser/`):

| Pack | Rulebase | Rules |
|---|---|---|
| apps | (no objects) | Demo targets: which predefined catalog apps (`*_apps`) and test sites (`*_urls`) each rule targets |
| signin | Sign-in | allow POV users; optional location block, BYOD prompt |
| access-data | Access & Data Control | granular rules: watermark, clipboard (one app fully blocked, another inspected by DLP), print, screenshot, data masking, DevTools+download containment, upload control (personal storage blocked by file type; file-transfer sites inspected by DLP), read-only social, camera/mic, GenAI justify / no-paste / typing guard, GenAI prompt collection on every GenAI rule plus one rule for the whole Artificial Intelligence category (`pab_genai_prompt_logging`), site block, custom header + UA, social-login restriction; Advanced WildFire file scanning and live-page scanning on every rule that allows traffic (no separate scanning rule), plus one contrast rule with scanning off for the EICAR site (`pab_scan_contrast`) so the demo shows the difference; enhanced logging with screenshot evidence on every rule that blocks or warns (`pab_evidence_type`, default `screenshots`; DLP rules also keep the matched data snippet); optional corp-only login, element hiding, DLP |
| security | Browser Security | 9 themed rules: extensions, web protection, device APIs, exploit mitigation, session trust, browser lock + PIN, credentials/privacy, network, printing/external apps |
| customization | Browser Customization | branding, startup/home, shortcuts + sidebar, notices + admin messages, safe search |

ADEM (`packs/adem/`, `prisma_adem.py`, GUI tab **ADEM**) - pushed through SCM like Prisma Access:

| Pack | What it does |
|---|---|
| service | FQDN objects for the ADEM service, an allow rule for agent registration/upload, and a no-decrypt rule (ADEM uses certificate auth) - at the top of the rulebase |
| synthetic-tests | allow rules for ADEM path tests (ping, traceroute, ICMP) and web tests to the app test targets, tagged `ADEM-<suffix>` |
| app-tests | guided: best-practice app tests (M365, Teams and Zoom split-tunnelled, Salesforce, Google, one private app) |
| self-serve | guided: End User Coaching brand profile and ADEM Self-Serve notifications (CPU, memory, Wi-Fi, internet outage) for the POV group, with message text |

The ADEM public API is read-only (telemetry), so app tests and Self-Serve notifications are a checklist
in the Demo script tab, the run log and the Excel "Manual Steps" sheet. Run ADEM after the Prisma Access
packs so its no-decrypt rule stays above the Decrypt-All rule.

Endpoint DLP (`packs/endpoint-dlp/`, `endpoint_dlp.py`, GUI tab **Endpoint DLP**) - Enterprise DLP API
`/v2/api/endpoint-policies`:

| Pack | What it does |
|---|---|
| coaching | guided: Block and Coaching notification templates (End User Coaching), brand profile, and the Push Policies step |
| peripheral-control | allow USB for an approved group (`edlp_usb_approved_groups`), optionally block USB for everyone else (`edlp_block_all_usb`) |
| data-in-motion | with a DLP data profile (DLP picker / `edlp_data_profile`): block sensitive files to USB and print, alert/coach on network shares |

The public API reference lists the endpoint-policies paths but not the body format, so the toolkit maps
pack fields to the API in one function (`engine.edlp_body`). **Inspect tenant** (`endpoint_dlp.py inspect`)
shows the rules and peripherals already on the tenant as raw JSON; if a first run is rejected, compare
with a rule created by hand in SCM and adjust that function. Pushing Endpoint DLP rules to the agents
has no API: use Endpoint DLP Policy > Push Policies in SCM.

**Rules grouped by control type.** Each Prisma Browser rule names a `section` in its pack (Threat Prevention, Access &
Login Control, Sensitive App Protection, Upload Control, Social Media, Generative AI, Demo & Testing, Any Site; Browser
Hardening, Web & Network Protection, Identity & Session; Branding & Experience, Content Filtering; Sign-in Access). On
push the toolkit creates missing sections (`<name> - <suffix>`), moves each rule into its section in pack order and puts
the POV sections on top; the tenant's own rules and sections stay below in their order. Cleanup deletes the POV
sections once they are empty. The GUI preview shows the same sections.

**Predefined applications and categories, not custom apps.** So events and reports show the real application,
rules target what the tenant already knows:

- Prisma Browser rules list catalog (App-ID) apps as `Name (site, site)` in `catalogApps` (for example
  `Mega (mega.nz, mega.io)`). At apply time the toolkit looks up the app's ID. If the tenant's catalog doesn't have
  the app, or the app's URL list doesn't cover a site in brackets, the rule matches that site by URL instead. No
  custom application is created; the run log notes every URL fallback.
  URL categories go in `webClassifications` (for example `ArtificialIntelligence`). Only test sites that are not
  real applications (dlptest.com, example.org, httpbin.org, eicar.org) are matched by URL (`sites`).
- Prisma Access GenAI rules use App-IDs (`sanctioned_ai_apps`) and the predefined `artificial-intelligence` URL
  category. An App-ID the tenant doesn't have is left out of the rule with a note. The only custom URL categories left are the customer's own block and allow lists.
- Cleanup also removes the custom apps and the `Sanctioned-AI-<suffix>` URL category that earlier versions created
  (packs list such objects under `retired`).

Override any value with `--var key=value`, the GUI Variables tab, or `variables` / `access_variables` /
`browser_variables` in `tenants.yaml`. Add a pack by dropping a YAML file into the product's pack folder.

Offline test: `python tests/test_mock.py`.

## Sign-in

When the GUI listens on anything other than localhost (always in Docker), it requires a sign-in.
The first visit shows **Create account**: choose a username and password (10+ characters). They are
stored only as a salted PBKDF2 hash in `data/auth.json`. Sessions last 12 hours (`POV_SESSION_HOURS`),
failed sign-ins are rate-limited (5 per minute per IP), and the header has Change password and Sign out.
Forgot the password? Delete `data/auth.json` and restart the container; the next visit offers setup again.
Headless alternative: set `POV_GUI_USER` and `POV_GUI_PASSWORD` in `.env`.

## Docker

Every push to `main` builds a multi-arch image (amd64 + arm64) and publishes it to GitHub Container
Registry as `ghcr.io/s-asadraza/prisma-pov-toolkit` (see `.github/workflows/docker-publish.yml`).

### Run the published image (no checkout needed)

You only need `docker-compose.yml`, `.env` and a `config/` folder:

```bash
mkdir -p pov && cd pov && mkdir -p config runs exports data
curl -fsSLO https://raw.githubusercontent.com/s-asadraza/prisma-pov-toolkit/main/docker-compose.yml   # private repo: copy it instead
# config/tenants.yaml  -> your tenants (template: tenants.example.yaml)
# .env                 -> POV_IMAGE=ghcr.io/s-asadraza/prisma-pov-toolkit:latest and the secrets

echo <PAT with read:packages> | docker login ghcr.io -u <github-user> --password-stdin   # private package only
docker compose pull && docker compose up -d          # GUI on http://127.0.0.1:8765
docker compose run --rm pov-toolkit prisma_browser.py apply -t acme-pov -u all
```

Without compose:

```bash
docker run -d --name pov-toolkit -p 127.0.0.1:8765:8765 --env-file .env \
  -v "$PWD/config:/app/config:ro" -v "$PWD/runs:/app/runs" -v "$PWD/exports:/app/exports" \
  ghcr.io/s-asadraza/prisma-pov-toolkit:latest
```

Update to the latest build: `docker compose pull && docker compose up -d`. Pin a release with a tag
such as `:2.0.0` in `POV_IMAGE`.

| Host path | Container | Purpose |
|---|---|---|
| `./config/tenants.yaml` | `/app/config/tenants.yaml` (read-only) | Tenant definitions (`POV_CONFIG`) |
| `.env` | environment | `POV_IMAGE`, secrets named by `client_secret_env` |
| `./runs`, `./exports` | `/app/runs`, `/app/exports` | Reports, demo scripts, Excel files |
| `./data` | `/app/data` | Sign-in account (`auth.json`) |
| `./packs` (optional, commented out) | `/app/packs` | Use host-edited packs instead of the image's |

The port is published on localhost only. To open it to other machines, change the port mapping to
`"8765:8765"`; the sign-in page protects it. Anyone who signs in can push policy with the stored
credentials, so use a strong password. The container runs as UID 1000; if `runs/` or `exports/` are not writable,
`chown 1000 runs exports`.

### Build from source

```bash
docker compose up -d --build
```

## Publishing a release

```bash
git tag v2.1.0 && git push origin v2.1.0     # -> :2.1.0, :2.1 and :latest
```

Pull requests run the tests and a test build without publishing. Never commit `config/tenants.yaml`
or `.env`; both are git-ignored and excluded from the image.
