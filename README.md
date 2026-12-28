# Horus Intel Builder

Builds the signed threat-intelligence pack that Horus products download. This builder is private tooling; it is not shipped with the apps.

## Sources

| Source | Used by Horus for |
|---|---|
| CISA KEV + NVD records (+ EPSS) | Installed software whose version has actively exploited vulnerabilities |
| NVD records, last four years (`vulns.py`) | `vuln_apps`: 40 or so common Windows programs with serious flaws that a newer version fixes. `windows.used`: for each Windows build, the flaws used in real attacks and the update that fixes them |
| endoflife.date | Software and Windows versions that are out of support |
| Microsoft Windows release health | How far behind on updates a Windows build is |
| LOLDrivers | Known vulnerable or malicious drivers (BYOVD) |
| Echap stalkerware-indicators | Mobile stalkerware (package names and certificates) |
| CISA KEV (Android, Qualcomm, Mali, Samsung) | Exploited mobile vulnerabilities |
| ThreatFox + Echap C2 | Command-and-control domains and IPs, compared with the DNS cache and connections |
| IEEE OUI (silverwind/oui-data) | Vendor names for devices on the home network |
| phishunt.io (CC0 1.0) + Phishing.Database (MIT) while recent + destroylist (MIT, live primary list without popular sites) | Phishing domains for the link check (Bloom filter). phishunt's feed covers 24 hours, so each domain is kept 30 days in `phish-state.json`, a release asset whose SHA-256 is recorded in the signed pack |
| Egyptian banks and wallets list | Detecting fake bank apps installed from outside a store |
| `app_floors.json` | The oldest safe version of apps that open content from strangers, reviewed by hand; each entry carries its source. Chrome, WebView and Edge are added by `chromium_floors` from CISA KEV: the main version that fixed the newest flaw used in attacks, 21 days after CISA listed it |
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

A source that stops updating, moves or breaks is reported in the build log as a line starting `STALE:`. The daily workflow turns those lines into a GitHub issue, "Threat-intel source is stale".

## When a source breaks

On 2026-12-22 Phishing.Database split its file. The old address answered 404, the builder read that as an empty list, and the pack went from 394,010 phishing domains to 1,332 without a warning. Since then:

1. A missing file is an error (`must_get`), never an empty list.
2. Phishing domains come from three sources, so one can fail alone. If the total falls by more than half, yesterday's list is kept.
3. `check_pack.py` stops a pack when any counter is under its floor or fell by half. Phones keep the last good pack.
4. Every run publishes `intel-status.json`, also when it fails. The hourly health check in horus-mobile reads it, and separately checks the published pack's own numbers.

If a source really became smaller, run the workflow by hand with `accept_drop`. `python test_sources.py` replays the failure.

## Brand watch

`brand_watch.py` reads the domains registered in the last ten days (WhoisDS free list, via cenk/nrd) and writes the ones that resemble a brand in `eg_brands.json` to `brand-watch.json` on the release. They are unreviewed candidates: only an address the owner confirms in Horus Studio is added to `community.json`, with `"src": "watch"`, and it joins the phishing list, because no user reported it.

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
- destroylist (phishdestroy/destroylist): MIT license, Copyright (c) 2019 PhishDestroy.
- New domains (cenk/nrd, from whoisds.com): read only to look for brand look-alikes; the list itself is not republished.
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

## Android malware fingerprints

`malware.sha256` holds every kind of file (the Windows edition uses it). `malware.apk` holds APK files only: MalwareBazaar's newest each day (about a hundred), ThreatFox's `apk.*` families,
and, while the list is under 5,000, the known Android families and tags and the full index. It grows daily up to 30,000, newest first. The phone pack carries this list as `malware_sha256` once it holds 500 or more.

`malware.short` is every fingerprint seen so far, up to 400,000, as the first 8 bytes of each SHA-256 (newest first, base64). It starts from the lists above and the known Windows families
(`WIN_FAMILIES`, asked again on Mondays). The Windows edition reads it beside `malware.sha256`; the phone pack does not carry it.

## Keys malware is signed with

A fingerprint stops matching when one byte of the file changes; the key that signed it usually stays. `malware.certs` (phones: `malware_certs`) lists the keys that signed at least two
different APKs of one known family, as `serial|valid from|valid to`, because MalwareBazaar gives no fingerprint of the key. Left out on purpose: the public keys that come with Android's source
code, developers' debug keys, keys found with three or more unrelated families (passed around), any key seen with Triada, which hides inside honest companies' apps, and keys made more than two years before the first malware found with them, because those came with a tool
(the first list, on 2026-12-28, held the ready-made keys of the B4A app maker and of the packer dpt-shell). Keys named "test", "debug" and the like are left out too. The build log prints the list with the names, for review. Judged on Mondays, and on
every run while the APK list is under 5,000; other days keep the last list. A phone uses it only for apps that did not come from a store.
