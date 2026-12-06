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
