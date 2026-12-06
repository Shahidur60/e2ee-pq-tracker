# E2EE Post-Quantum Tracker

Which end-to-end encrypted (E2EE) messaging apps are safe against quantum computers, layer by layer, with daily scans and cited evidence.

**Live site:** https://shahidur60.github.io/e2ee-pq-tracker/

## What it checks

Every app is assessed on the same eight layers, split by the threat they face:

| Layer | Name | Threat |
|---|---|---|
| L1 | Transport | Harvest now, decrypt later |
| L2 | Session setup | Harvest now, decrypt later |
| L3 | Ratchet | Harvest now, decrypt later |
| L4 | History and backup | Harvest now, decrypt later |
| L5 | Identity keys | Impersonation |
| L6 | Verification (safety numbers) | Impersonation |
| L7 | Device linking | Impersonation |
| L8 | Key directory / transparency | Impersonation |

Each cell carries an evidence level: documented, observed, tested, inferred or claimed. Grades A to D (and U for not enough evidence) are computed from layers L2 to L8; L1 is shown but not graded.

## How it works

A GitHub Action (`.github/workflows/scan.yml`) runs every day and:

1. **TLS scan:** one handshake per app server with OpenSSL 3.5+, offering `X25519MLKEM768` and `X25519`, records which the server picks.
2. **Document scan:** downloads each security whitepaper or spec, hashes its text and counts post-quantum terms.
3. **Code scan:** shallow-clones each app and library repository and searches it with `git grep` for post-quantum primitives, plus a scan of public web-client JavaScript bundles.

Differences from the previous run go to `data/changes.json` and `feed.xml`. Statuses in `data/apps.json` change only after a human reviews the evidence.

## Files

| Path | Contents |
|---|---|
| `data/apps.json` | Curated per-app, per-layer statuses with sources |
| `data/libraries.json` | Shared crypto libraries (libsignal, vodozemac, OpenMLS, ...) |
| `data/scans/latest.json` | Output of the latest automatic scan |
| `data/changes.json`, `feed.xml` | Change log |
| `scanner/scan.py`, `scanner/config.json` | Scanner and its targets |

## Run locally

```bash
pip install -r scanner/requirements.txt
python scanner/scan.py                                        # all scans (needs OpenSSL 3.5+ and git)
python scanner/scan.py --only tls,docs                        # a subset
python -m http.server                                         # then open http://localhost:8000
```

## Ethics

Scans make one request per target per day and touch only public servers, documents and code. Lab tests use only our own devices and accounts.

## Request an app

Open an issue with the "Track an app, server or library" form.

## Live scan (the Scan button)

One Scan click runs up to four checks on GitHub's servers and shows the result on the page in about 1 to 3 minutes:

| Step | What it does | Code |
|---|---|---|
| Server TLS test | Which key exchange each named server picks (OpenSSL 3.5+) | `scanner/scan.py` `tls_scan` |
| APK scan | Reads an Android app from a direct https link, never runs it: package and version, signing keys, crypto libraries, post-quantum and classical algorithm names in the code | `scanner/apk_scan.py` |
| Code scan | Shallow clone and git grep of a public repository | `scanner/scan.py` `code_scan` |
| Rule-based check (free, always runs) | Fixed keyword rules read the security documents and draft the 8-layer report card; same input, same answer | `scanner/rules_assess.py`, `agent/rules.json` |
| AI assessor (optional, paid) | Standardized agent that drafts the 8-layer report card; runs only if an API key is added | `scanner/agent.py`, `agent/spec.json`, `agent/system_prompt.md` |

How the pieces connect: the page sends the request to a Cloudflare Worker (`worker/`), which holds the only GitHub token and starts the `Live scan` workflow (`.github/workflows/live-scan.yml`). The workflow writes progress after every step to `results/<date>/<id>.json` on the `scan-results` branch, and the page reads it back through the Worker. Every result has a permanent link (`?scan=<id>`).

### Running it for free

Everything except the optional AI assessor runs on free services: GitHub Actions and GitHub Pages (free for public repositories) and the Cloudflare Workers free plan. Leave out `ANTHROPIC_API_KEY` and the AI step is simply skipped; the rule-based check gives the report-card draft instead.

The rule-based check reads the user's document links plus, for tracked apps, the documents the daily scan already follows. It splits them into sentences and matches fixed patterns for each layer's topic and for post-quantum and classical algorithm names, with filters for hypothetical wording, bibliography entries, negations ("not quantum-secure"), and sentences about other technologies. Quotes are the matching sentences, so they are verbatim. Every rule is listed in `agent/rules.json`, and its version is shown with each result.

Checked against the reviewed report cards, it agrees on every layer it answers for WhatsApp, Signal and Google Messages. It is weaker on long multi-product documents (such as Apple's 266-page platform guide) and on PDFs whose text extraction runs words together (Threema), where it answers unknown rather than guess.

### The AI assessor is standardized

Every run follows the same versioned spec (`agent/spec.json`): the same four steps, rubric, limits, model and output schema. The model only does two of the steps; plain code does the rest:

1. **Discover** (model): web search for the app's official security documents. Only URLs that really came back from search are kept.
2. **Collect** (code): our scanner downloads the documents itself and records each one's SHA-256.
3. **Assess** (model): fills the 8-layer rubric from those documents and the scan results only, in a fixed JSON format. Every status other than unknown must cite a document and quote it.
4. **Verify** (code): each quote must appear word for word in the cited document, or that layer is reset to unknown. A server scan can support only L1, and an APK scan can never prove a layer post-quantum (code being shipped does not mean it is used). The grade is computed by the same rule as the website, never by the model.

Results are labelled as drafts. They do not change the reviewed report cards; a researcher does that. The number of AI runs per day is capped (`daily_ai_runs`); each run costs roughly US$0.30 to $1.50 at list price, depending on document length.

### Setup (once)

Add these repository secrets (Settings → Secrets and variables → Actions):

| Secret | What it is |
|---|---|
| `ANTHROPIC_API_KEY` | Optional, paid. Claude API key for the AI assessor (console.anthropic.com). Without it, the free rule-based check is used. |
| `CLOUDFLARE_API_TOKEN` | Cloudflare API token with the "Edit Cloudflare Workers" template |
| `CLOUDFLARE_ACCOUNT_ID` | Your Cloudflare account ID (dashboard sidebar) |
| `DISPATCH_TOKEN` | Fine-grained GitHub token for this repository only, with **Contents: read and write** |

Then run the **Deploy scan Worker** workflow (Actions tab → Deploy scan Worker → Run workflow). It deploys the Worker and writes its address into `assets/config.js`, which switches the Scan button on.

Limits: 3 scan requests per visitor per minute, at most 5 servers, 3 documents and a 300 MB APK per request. Scan requests and results are public in this repository.
