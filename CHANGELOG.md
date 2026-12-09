# Changelog

What changed in each version of the Prisma SASE POV Runner. The GUI reads this file to show what is new.

## 2.27.6 (2026-12-09)
- Support & feedback removed from the header
- Expand all and Collapse all are one button in the policy preview

## 2.27.5 (2026-12-09)
- Check for updates button at the top right (the orange Update available button takes its place when there is one)

## 2.27.4 (2026-12-09)
- One variable, pab_corp_email_domains (default: the Cloud Identity Engine domains), for both corporate-login rules, shown with the main variables; pab_login_allowed_domains is merged into it
- Expand all and Collapse all in the policy preview

## 2.27.3 (2026-12-09)
- Orange "Update available" button at the top right: shows what changed and offers Install now
- An update found by a check downloads at once, and Install now works before the download has finished; failed checks retry after 5 minutes

## 2.27.2 (2026-12-09)
- Repository renamed to prisma-pov-runner and now public; the image is ghcr.io/s-asadraza/prisma-pov-runner and no GitHub token is needed

## 2.27.1 (2026-12-09)
- **Improvement:** Push on Prisma Browser goes straight to the confirmation, without checking the tenant first; the push itself still only updates rules that differ

## 2.27.0 (2026-12-09)
- **New feature:** Automatic updates inside the app's own container (nothing extra to install): it downloads and checks a newer version, installs it at 03:00 local time when nothing is running, or straight after the container starts if it was off, and falls back to the previous version if the new one fails to start
- **New feature:** "What's new" pop-up after an update, with each change marked New feature, Improvement or Bug fix
- **New feature:** The update button shows the coming version, with Install now
- **New feature:** Time zone chosen when the account is created (pre-filled from the browser), changeable on the Account page; it sets when automatic updates install

## 2.26.8 (2026-12-09)
- Demo script: HTTPS test uses the Site settings > Insecure content override on mixed-script.badssl.com (grey page = script blocked, red = it ran); Device API test checks the managed (building icon) settings in the site panel

## 2.26.7 (2026-12-09)
- Push preview and delta push no longer report unchanged rules as changed: the tenant's way of returning user groups, URLs (plain text, https://host/*, without www.), list order and empty values is treated as the same configuration
- Demo script: concrete examples for the risky-extension test (Proxy SwitchyOmega 3 / Developer mode), social login (SoundCloud or Quora "Continue with Facebook") and external apps (mailto link, zoom.us/test)

## 2.26.6 (2026-12-09)
- Push and Push and commit first compare with the tenant and show what is new, what changed (for example sites added or removed, mode) and what stays unchanged; nothing is written until you confirm. If nothing changed it says so (Push and commit can still publish the draft)
- Upload and download tests work without an account: gofile.io (upload blocked by file type), filebin.net (upload blocked by DLP), dlptest.com Sample Data (downloads open only in Prisma Browser)

## 2.26.5 (2026-12-09)
- Push sends only changes: existing rules that already match the pack and Variables are left alone, changed ones are updated (the log names what changed), and nothing is published when nothing changed. "Overwrite" is now "Rewrite all"
- Prisma Browser: PAB-Posture-Block-Sensitive is scoped to the Windows devices device group, so it only blocks Windows devices that fail the posture check; extension users are sent to Prisma Browser for the sensitive app by the extension handoff rule
- Home page URL is a key variable
- Demo script: clearer safe-search test

## 2.26.4 (2026-12-03)
- Prisma Browser cleanup: with some rules unticked, the objects only the deleted rules used (private and RDP/SSH apps, device groups) are deleted too; objects a remaining rule still needs are kept
- Prisma Browser cleanup keeps the DLP data profile (reusable)

## 2.26.3 (2026-12-03)
- Only Prisma Browser is selectable for now; Prisma Access, ADEM and Endpoint DLP tabs are greyed out (code kept)
- Prisma Browser: every demo test is linked to the rules it checks; untick a rule and its test leaves the demo script, Excel / PDF and the Word test results

## 2.26.2 (2026-12-03)
- Tenant card: Delete button next to Edit (it was only inside the Edit form); Test connection shortened to Test

## 2.26.1 (2026-12-03)
- Policy preview lists only rules. Objects the ticked rules need (DLP data profile, private and RDP/SSH applications, device groups, profiles, tags...) are created with them in the background; unused objects are not pushed
- Variables: true/false and fixed-choice values are drop-downs; the brand colour has a colour picker (and is shown with the key variables)

## 2.26.0 (2026-12-02)
- Basic mode (wizard) removed; the tool opens straight into the full view
- Pack list removed from the left: pick what to push in the Policy preview. Object groups and policy sections are collapsed, open when clicked and each has a check box for the whole group or section. Packs ticked before are kept
- Previous runs of the tenant (all products: status, counts, report and log) shown on the left under the tenant
- Demo script and Word test results only include the sections and packs with ticked rules

## 2.25.1 (2026-12-02)
- Policy preview: rule sections are collapsed and expand when clicked
- Removed the SCM authentication profiles line from the users box

## 2.25.0 (2026-12-02)
- Prisma Browser: rules match public applications by URL instead of App-ID catalog apps (the *_apps variables are gone; their sites are now in the *_urls lists, and an old *_apps value in tenants.yaml is still read as URLs)
- Prisma Browser: only the key variables are shown - prefix, customer name, public application URLs and private applications. The rest keep best-practice defaults ("Show all variables" in Advanced mode, or tenants.yaml)
- Demo script: "Test results (Word)" export - customer details, summary, prerequisites, every test with expected behavior, clickable Pass / Fail / N/A boxes, notes column and sign-off (landscape A4, no extra dependency)

## 2.24.2 (2026-11-30)
- Advanced mode: cleaner main page - pack descriptions, prerequisites, rule descriptions, variable descriptions and help paragraphs moved into hover tooltips

## 2.24.1 (2026-11-30)
- Basic mode: use cases split into real sub use cases - Prisma Browser by policy section (or by rule when a use case has one section), other products one per policy rule; each with its tests. Supporting objects (tags, profiles, URL lists) go with the use case

## 2.24.0 (2026-11-30)
- Basic mode: previous runs of the tenant on the first page (all technologies, with counts, report and log), the last push on each technology card and recent runs on the Run step
- Mode is a Basic / Advanced drop-down in the header
- Basic mode: use cases split into sub categories (policy groups) that can be ticked one by one

## 2.23.0 (2026-11-30)
- Basic mode (opens by default): a step-by-step wizard - tenant, technology, single or multiple users, use cases with what the customer will see, settings in plain inputs, review and run (check only, push, push and commit), and a progress view in plain words
- Advanced mode keeps every option; both modes share the same choices

## 2.22.1 (2026-11-29)
- Fix: signing in was refused with "cross-site request refused" (the browser sent the login form with Origin: null)

## 2.22.0 (2026-11-29)
- New logo, shown in the browser tab and on the main and sign-in pages
- Update check: the GUI shows when a newer version is available, what changed, and how to update

## 2.21.0 (2026-11-29)
- Security hardening (headers, CSRF origin check, proxy trust, size limits, path safety, container hardening, pinned deps) and performance (cached rule/device-group/profile lookups, pack cache, network retries)

## 2.20.1 (2026-11-28)
- Demo guide: 60-second posture wait highlighted, gambling.com example, real-time detection test page for live page scanning

## 2.20.0 (2026-11-28)
- Delete tenant wipes credentials, saved values, reports, logs, exports and job logs
- Prisma Browser category blocking (Gambling)

## 2.19.2 (2026-11-28)
- DLP profile: look up data patterns by name on each tenant, show the v1 error
- Demo cells: steps on new lines and highlighted commands

## 2.19.1 (2026-11-28)
- Prisma Browser is the first tab and opens by default

## 2.19.0 (2026-11-28)
- Load service account credentials from the SCM CSV

## 2.18.0 (2026-11-28)
- Zero Trust Access pack: device posture (Windows version + firewall) at sign-in and on the sensitive app, just-in-time admin approval, extension handoff to Prisma Browser
- Demo Behavior columns with updated extension wording

## 2.17.0 (2026-11-28)
- Variables grouped into categories with descriptions
- Demo table: Prisma Browser then Extension column, differences highlighted

## 2.16.0 (2026-11-28)
- Demo script as a table grouped by policy section with Prisma Browser vs Extension expectations
- Copy, Excel and PDF export

## 2.15.1 (2026-11-28)
- Create the POV DLP profile the way SCM does (v1 API), set block + non-file inspection, fall back to Sensitive Content

## 2.15.0 (2026-11-28)
- Rename to Prisma SASE POV Runner

## 2.14.1 (2026-11-28)
- Cleanup removes empty POV sections also when rules are selected (GUI)

## 2.14.0 (2026-11-28)
- One shared <suffix>-profile DLP data profile for Prisma Access, Prisma Browser and Endpoint DLP
- DLP picker hidden (kept for later)

## 2.13.0 (2026-11-28)
- Private Access pack (internal web, RDP, SSH apps with placeholders)
- Toolkit-created Any-CCN-SSN DLP profile for the Prisma Browser DLP rules
- README requirements trimmed

## 2.12.0 (2026-11-27)
- Prisma Browser rules grouped into sections by control type
- DeepSeek redirect by URL
- Extension_list
- Stripe clipboard DLP on all of stripe.com

## 2.11.1 (2026-11-27)
- Tracking on every Prisma Browser access rule (redirect rule failed without it)

## 2.11.0 (2026-11-27)
- GenAI prompt collection
- Malicious URL category block, corporate-only login (CIE domains), redirect rule
- Catch-all sets all login controls
- EICAR contrast turns scanning off

## 2.10.2 (2026-11-27)
- Retry without wildcard subdomain URLs when a control accepts exact hosts only

## 2.10.1 (2026-11-27)
- Send Prisma Browser rule URLs as {url} objects
- Notes under the right rule

## 2.10.0 (2026-11-27)
- Predefined apps and URL categories instead of custom apps (URL fallback)
- App-IDs for sanctioned GenAI

## 2.9.2 (2026-11-27)
- Users for all policies dropdown
- Page through all Prisma Browser users and groups

## 2.9.1 (2026-11-27)
- One users/groups value for all Prisma Browser rules

## 2.9.0 (2026-11-27)
- Prisma Browser sign-in identity and per-rule user/group picker

## 2.8.2 (2026-11-27)
- Screenshot evidence value 'screenshots'
- DLP data snippet

## 2.8.1 (2026-11-27)
- Overwrite gets the same handling as create for Prisma Browser rules

## 2.8.0 (2026-11-27)
- Enhanced logging with screenshots
- Split clipboard and upload rules

## 2.7.0 (2026-11-26)
- Tenant tag as a suffix in names (Block-QUIC-POV137)

## 2.6.1 (2026-11-26)
- No malware-scanning controls on Prisma Browser rules with a DLP profile

## 2.6.0 (2026-11-26)
- Prisma Browser rule order, malware scanning on every allow rule

## 2.5.1 (2026-11-26)
- Rename to Prisma SASE POV Toolkit
- Support and feedback contact in the header

## 2.5.0 (2026-11-26)
- ADEM and Endpoint DLP tabs

## 2.4.0 (2026-11-26)
- Real-tenant fixes, Push / Push and commit, DLP picker, tenant prefix

## 2.3.0 (2026-11-26)
- Saved tenants, detailed run log, folder dropdown

