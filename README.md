# Horus Intel Builder

Builds the signed threat-intelligence pack that Horus products download. This builder is private tooling; it is not shipped with the apps.

## Sources

| Source | Used by Horus for |
|---|---|
| CISA KEV + NVD records (+ EPSS) | Installed software whose version has actively exploited vulnerabilities |
| endoflife.date | Software and Windows versions that are out of support |
| Microsoft Windows release health | How far behind on updates a Windows build is |
| LOLDrivers | Known vulnerable or malicious drivers (BYOVD) |
| Echap stalkerware-indicators | Mobile stalkerware (package names and certificates) |
| CISA KEV (Android, Qualcomm, Mali, Samsung) | Exploited mobile vulnerabilities |
| ThreatFox + Echap C2 | Command-and-control domains and IPs, compared with the DNS cache and connections |
| IEEE OUI (silverwind/oui-data) | Vendor names for devices on the home network |
| phishunt.io (CC0 1.0) + Phishing.Database (MIT) while recent | Phishing domains for the link check (Bloom filter). phishunt's feed covers 24 hours, so each domain is kept 30 days in `phish-state.json`, a release asset whose SHA-256 is recorded in the signed pack |
| Egyptian banks and wallets list | Detecting fake bank apps installed from outside a store |
| `community.json` | Scam links and numbers reported by users and approved in Horus Studio |

## Keys

- `keys/horus-intel-private.pem` is the **private signing key**. Anyone holding it can make a fake pack that Horus will trust, so **never share it or commit it**. Keep it only in encrypted backups.
- `keys/horus-intel-public.json` is the public key. The same key is built into the apps (for example `Intel.kt` in horus-mobile).

## Run locally

```
pip install -r requirements.txt
python build_intel.py --out out
```

The output is `out/horus-intel.json`, `out/horus-intel.sig` and `out/phish-state.json`.

A source that stops updating is reported in the build log as a line starting `STALE:`. The daily workflow turns those lines into a GitHub issue, "Threat-intel source is stale".

## Daily build on GitHub

1. Add the private key as a repository secret named `HORUS_INTEL_KEY` (Settings > Secrets and variables > Actions). `.gitignore` keeps the `keys` folder out of the repository.
2. Run "Horus threat-intel pack" once from Actions. After that it runs every day at 03:17 UTC.
3. The pack is published to the `intel` release:
   `https://github.com/medhatsaif010/horus-intel/releases/download/intel/`

## abuse.ch key (optional)

ThreatFox data needs a free key. Create an account at https://auth.abuse.ch, copy the Auth-Key, and add it as a secret named `ABUSECH_AUTH_KEY`. Without it, the pack uses the Echap indicators only.

## Licenses

- CISA KEV and NVD: US government public data. NVD asks for this notice: "This product uses data from the NVD API but is not endorsed or certified by the NVD."
- EPSS: free to use with credit to FIRST.
- endoflife.date: MIT license.
- ThreatFox: CC0.
- Echap stalkerware-indicators: CC BY 4.0, credit required.
- LOLDrivers: check their repository license before commercial use, and credit them.
- MVT indicators (mvt-project/mvt-indicators): MIT license, Copyright (c) 2022 MVT. The sets inside come from Amnesty International, Citizen Lab, Google, Lookout and others.
- phishunt.io: CC0 1.0.
- Phishing.Database (Phishing-Database/Phishing.Database): MIT license.
- Chrome UX Report (Google): "CrUX datasets by Google are licensed under a Creative Commons Attribution 4.0 International License." Top 1M origins via zakird/crux-top-lists.
- Majestic Million (majestic.com): CC BY 3.0, credit required.
- CrUX and Majestic together make the monthly popular.bin (the "popular" list), instead of Tranco, because Tranco's default list mixes in Cloudflare Radar data under CC BY-NC 4.0 (non-commercial only).

## Control file (Horus Studio)

`control.json` lets the app owner change what phones do without a new version: switch a feature off, ask phones
older than a version to update, or offer a new update to only part of the phones first. It is edited from Horus
Studio (owner only). `.github/workflows/control.yml` signs it with the intel key over the prefix
`horus-control-v1\n` (so it can never pass as a threat pack, or the other way round) and publishes
`control.json` + `control.sig` to the `intel` release. Only commits by the owner are signed. Phones accept a file
only if the signature verifies and its `seq` is newer than the last one they accepted. Test: `python test_control.py`.
