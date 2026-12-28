#!/usr/bin/env python3
"""
Horus threat-intel pack builder.

Pulls public sources, keeps only what Horus needs, and writes a small signed
pack that Horus downloads and checks offline:

  * CISA Known Exploited Vulnerabilities (KEV) + NVD version ranges + EPSS
  * endoflife.date support dates for common Windows software
  * Windows 11 / 10 cumulative-update builds (patch level)
  * LOLDrivers vulnerable / malicious driver hashes
  * Stalkerware (Echap) and mercenary spyware (MVT indicators: Pegasus, Predator, ...)
  * C2 (ThreatFox), malware URLs and hashes (URLhaus, MalwareBazaar)
  * Active phishing domains (phishunt.io, Phishing.Database while recent) as a compact Bloom filter

Usage:
  python build_intel.py --out out/ --key keys/horus-intel-private.pem
  (key can also come from env HORUS_INTEL_KEY, PEM text, for GitHub Actions)

Needs: pyyaml, cryptography.
"""
import argparse, base64, csv, datetime as dt, gzip, hashlib, io, json, math, os, re, sys, time, urllib.request, urllib.error
import yaml
import android_exposure
import vulns

UA = {"User-Agent": "Horus-Intel-Builder/1.0 (+https://github.com)"}
GH = "https://raw.githubusercontent.com"
HERE = os.path.dirname(os.path.abspath(__file__))


def get(url, timeout=120, tries=3):
    last = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            last = e
        except Exception as e:  # network hiccup
            last = e
        time.sleep(2 * (i + 1))
    raise RuntimeError(f"GET {url} failed: {last}")


def must_get(url, **kw):
    """Like get(), but a missing file is an error. A source that moved must never look like an empty list: on 2026-12-22
    Phishing.Database split its file, the old address answered 404, and the pack went from 394,010 phishing domains to
    1,332 without a word."""
    b = get(url, **kw)
    if not b:
        raise RuntimeError(f"GET {url}: the file is missing or empty (moved?)")
    return b


def get_json(url, **kw):
    b = get(url, **kw)
    return None if b is None else json.loads(b.decode("utf-8-sig"))


def iso(d):
    if isinstance(d, (dt.date, dt.datetime)):
        return d.isoformat()[:10]
    return d if isinstance(d, str) else None


# --------------------------------------------------------------------- KEV
# CPE vendor:product -> how Horus finds it in "Installed software"
KEV_APPS = [
    # label, regex on installed DisplayName, NVD CPE vendor:product, regex on KEV "vendorProject product"
    ("WinRAR", r"^WinRAR", ["rarlab:winrar"], r"rarlab|winrar"),
    ("7-Zip", r"^7-Zip", ["7-zip:7-zip"], r"7-zip"),
    ("Google Chrome", r"^Google Chrome$", ["google:chrome"], r"google.*chrom"),
    ("Microsoft Edge", r"^Microsoft Edge$", ["microsoft:edge_chromium", "microsoft:edge"], r"microsoft.*edge|google.*chrom"),
    # two entries: a patched long-support version (ESR 128.14) has a smaller number than the ordinary fix (131.0.2)
    ("Mozilla Firefox", r"^Mozilla Firefox(?!.*\bESR\b)", ["mozilla:firefox"], r"mozilla.*firefox"),
    ("Mozilla Firefox ESR", r"^Mozilla Firefox.*\bESR\b", ["mozilla:firefox", "mozilla:firefox_esr"], r"mozilla.*firefox"),
    ("WPS Office", r"^WPS Office", ["kingsoft:wps_office"], r"kingsoft.*wps"),
    ("Notepad++", r"^Notepad\+\+", ["notepad-plus-plus:notepad\\+\\+"], r"notepad"),
    ("Adobe Acrobat / Reader", r"^Adobe Acrobat", ["adobe:acrobat_reader_dc", "adobe:acrobat_dc", "adobe:acrobat_reader", "adobe:acrobat"], r"adobe.*(acrobat|reader)"),
    ("Zoom", r"^Zoom( Workplace)?", ["zoom:meetings", "zoom:zoom", "zoom:workplace_desktop"], r"^zoom"),
    ("TeamViewer", r"^TeamViewer", ["teamviewer:teamviewer"], r"teamviewer"),
    ("AnyDesk", r"^AnyDesk", ["anydesk:anydesk"], r"anydesk"),
    ("VMware Workstation", r"^VMware Workstation", ["vmware:workstation", "vmware:workstation_pro", "broadcom:vmware_workstation"], r"(vmware|broadcom).*workstation"),
    ("Oracle VirtualBox", r"^Oracle (VM )?VirtualBox", ["oracle:vm_virtualbox", "oracle:virtualbox"], r"virtualbox"),
    ("FortiClient", r"^FortiClient", ["fortinet:forticlient"], r"forticlient"),
    ("Cisco Secure Client", r"^Cisco (AnyConnect|Secure Client)", ["cisco:anyconnect_secure_mobility_client", "cisco:secure_client"], r"anyconnect|secure client"),
    ("WinZip", r"^WinZip", ["corel:winzip", "winzip:winzip"], r"winzip"),
]


def nvd_record(cve):
    y = cve.split("-")[1]
    n = int(cve.split("-")[2])
    bucket = f"CVE-{y}-{n // 100:02d}xx"
    url = f"{GH}/fkie-cad/nvd-json-data-feeds/main/CVE-{y}/{bucket}/{cve}.json"
    return get_json(url, timeout=60)


def cpe_ranges(rec, cpes, esr=None):
    """[esr]: True keeps only long-support entries, False leaves them out, None takes all."""
    out = []
    for cfg in rec.get("configurations", []) or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m.get("criteria", "").split(":")
                if len(parts) < 6 or parts[2] != "a" or ":".join(parts[3:5]) not in cpes:
                    continue
                if esr is not None and esr != (parts[9:10] == ["esr"] or parts[4].endswith("_esr")):
                    continue
                if parts[10:11] and parts[10] in vulns.NOT_WINDOWS:
                    continue
                r = {k: m[k] for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if k in m}
                if not r and parts[5] not in ("*", "-"):
                    r = {"exact": parts[5]}
                if r:
                    out.append(r)
    return out


def build_kev(epss_on=True):
    kev = get_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json") \
        if os.environ.get("HORUS_USE_CISA") else None
    if not kev:
        kev = get_json(f"{GH}/cisagov/kev-data/main/known_exploited_vulnerabilities.json")
    vulns = kev["vulnerabilities"]
    apps = []
    all_cves = []
    for name, rx, cpes, krx in KEV_APPS:
        cands = [v for v in vulns if re.search(krx, (v["vendorProject"] + " " + v["product"]).lower())]
        ranges = []
        for v in cands:
            rec = nvd_record(v["cveID"])
            if not rec:
                continue
            rs = cpe_ranges(rec, cpes, name.endswith("ESR") if "Firefox" in name else None)
            if not rs:
                continue
            for r in rs:
                r.update({"cve": v["cveID"], "dateAdded": v["dateAdded"], "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                          "desc": v.get("vulnerabilityName", "")[:140]})
                ranges.append(r)
            all_cves.append(v["cveID"])
        if ranges:
            apps.append({"name": name, "match": rx, "ranges": ranges})
        print(f"  KEV {name}: {len(ranges)} ranges", file=sys.stderr)
    epss = {}
    if epss_on and all_cves:
        try:
            for i in range(0, len(all_cves), 80):
                d = get_json("https://api.first.org/data/v1/epss?cve=" + ",".join(all_cves[i:i + 80]), timeout=30)
                for row in (d or {}).get("data", []):
                    epss[row["cve"]] = float(row["epss"])
        except Exception as e:
            print(f"  EPSS skipped: {e}", file=sys.stderr)
    for a in apps:
        for r in a["ranges"]:
            r["epss"] = epss.get(r["cve"])
    android = []
    for v in vulns:
        vp, pr = v["vendorProject"].lower(), v["product"].lower()
        if vp == "android" or (vp == "google" and re.search(r"android|pixel", pr)) or vp == "qualcomm" \
                or (vp == "arm" and "mali" in pr) or (vp == "samsung" and "mobile" in pr):
            android.append({"cve": v["cveID"], "dateAdded": v["dateAdded"], "vendor": v["vendorProject"], "product": v["product"],
                            "desc": v.get("vulnerabilityName", "")[:140], "ransomware": v.get("knownRansomwareCampaignUse") == "Known"})
    android.sort(key=lambda x: x["dateAdded"], reverse=True)
    return {"catalogVersion": kev.get("catalogVersion"), "count": kev.get("count"), "apps": apps, "android": android}


# --------------------------------------------------------------------- EOL
EOL_PRODUCTS = [
    # slug, label, regex on DisplayName, where the cycle comes from
    ("office", "Microsoft Office", r"^Microsoft Office .*?\b(2010|2013|2016|2019|2021|2024)\b", {"from": "name"}),
    ("python", "Python", r"^Python (\d+)\.(\d+)\.\d+", {"from": "name"}),
    ("nodejs", "Node.js", r"^Node\.js", {"from": "version", "parts": 1}),
    ("dotnet", ".NET", r"^Microsoft \.NET (?:Runtime|SDK|Desktop Runtime|Host)\D*?(\d+)\.\d+", {"from": "name"}),
    ("oracle-jdk", "Java (Oracle JDK)", r"^Java\(TM\) SE Development Kit (\d+)|^Java (\d+) Update", {"from": "name"}),
    ("eclipse-temurin", "Java (Temurin)", r"^Eclipse Temurin JDK with Hotspot (\d+)", {"from": "name"}),
    ("powershell", "PowerShell 7", r"^PowerShell 7", {"from": "version", "parts": 2}),
    ("virtualbox", "VirtualBox", r"^Oracle (VM )?VirtualBox", {"from": "version", "parts": 2}),
    ("mysql", "MySQL Server", r"^MySQL Server (\d+\.\d+)", {"from": "name"}),
    ("postgresql", "PostgreSQL", r"^PostgreSQL (\d+)", {"from": "name"}),
]
STATIC_EOL = [  # products endoflife.date does not track
    {"product": "flash", "label": "Adobe Flash Player", "match": r"Adobe Flash Player", "eol": "2020-12-31"},
    {"product": "silverlight", "label": "Microsoft Silverlight", "match": r"Microsoft Silverlight", "eol": "2021-10-12"},
    {"product": "quicktime", "label": "QuickTime for Windows", "match": r"^QuickTime", "eol": "2016-01-01"},
]


def build_eol():
    out = []
    for slug, label, rx, how in EOL_PRODUCTS:
        b = get(f"{GH}/endoflife-date/endoflife.date/master/products/{slug}.md")
        if not b:
            print(f"  EOL {slug}: missing", file=sys.stderr)
            continue
        meta = yaml.safe_load(b.decode("utf-8").split("---")[1])
        cycles = []
        for r in meta.get("releases", []):
            e = r.get("eol")
            cycles.append({"cycle": str(r["releaseCycle"]).split("-")[0] if slug == "office" else str(r["releaseCycle"]),
                           "eol": iso(e) if not isinstance(e, bool) else (None if e is False else "1970-01-01"),
                           "latest": r.get("latest")})
        out.append({"product": slug, "label": label, "match": rx, **how, "cycles": cycles})
    return {"products": out, "static": STATIC_EOL}


def build_windows_cycles():
    b = get(f"{GH}/endoflife-date/endoflife.date/master/products/windows.md")
    meta = yaml.safe_load(b.decode("utf-8").split("---")[1])
    out = []
    for r in meta.get("releases", []):
        latest = str(r.get("latest") or "")
        m = re.match(r"10\.0\.(\d+)", latest)
        if not m:
            continue
        c = r["releaseCycle"]
        ed = "e" if c.endswith("-e") or "-e-" in c else ("iot" if "iot" in c else "w")
        out.append({"cycle": c, "label": r.get("releaseLabel", c), "build": int(m.group(1)), "edition": ed,
                    "eol": iso(r.get("eol")) if not isinstance(r.get("eol"), bool) else None})
    return out


# --------------------------------------------------------------------- Windows builds
def build_windows_builds():
    builds = {}
    pages = ["https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information",
             "https://learn.microsoft.com/en-us/windows/release-health/release-information"]
    for url in pages:
        try:
            html = get(url, timeout=60).decode("utf-8", "replace")
        except Exception as e:
            print(f"  builds page failed ({e})", file=sys.stderr)
            continue
        for row in re.findall(r"<tr[^>]*>(.*?)</tr>", html, flags=re.S | re.I):
            cells = [re.sub(r"<[^>]+>", "", c).strip() for c in re.findall(r"<td[^>]*>(.*?)</td>", row, flags=re.S | re.I)]
            txt = " ".join(cells)
            mb = re.search(r"\b(\d{5})\.(\d{2,5})\b", txt)
            md = re.search(r"\b(20\d\d-\d\d-\d\d)\b", txt)
            if not (mb and md):
                continue
            kb = re.search(r"KB\d{6,7}", row)
            builds.setdefault(mb.group(1), {})[int(mb.group(2))] = {"ubr": int(mb.group(2)), "date": md.group(1), "kb": kb.group(0) if kb else ""}
    if not builds:
        seed = json.load(open(os.path.join(HERE, "windows-builds-seed.json"), encoding="utf-8"))
        print("  using windows-builds-seed.json", file=sys.stderr)
        return seed
    return {k: sorted(v.values(), key=lambda x: x["ubr"], reverse=True)[:40] for k, v in builds.items()}


# --------------------------------------------------------------------- LOLDrivers
def build_drivers():
    d = get_json(f"{GH}/magicsword-io/LOLDrivers/main/loldrivers.io/content/api/drivers.json", timeout=300)
    seen, out = set(), []
    for e in d:
        cat = (e.get("Category") or "").lower()
        cat = "malicious" if "malicious" in cat else "vulnerable"
        for s in e.get("KnownVulnerableSamples", []) or []:
            h = (s.get("SHA256") or "").lower()
            if len(h) == 64 and h not in seen:
                seen.add(h)
                out.append({"sha256": h, "name": (s.get("Filename") or (e.get("Tags") or [""])[0] or "")[:60], "category": cat,
                            "id": e.get("Id", "")})
    return out


# --------------------------------------------------------------------- stalkerware
STALK_YAML = []


def build_stalkerware():
    d = yaml.safe_load(get(f"{GH}/AssoEchap/stalkerware-indicators/master/ioc.yaml").decode("utf-8"))
    STALK_YAML.extend(d)
    out = []
    for e in d:
        pk = [x for x in (e.get("packages") or []) if isinstance(x, str)]
        if pk:
            out.append({"name": e.get("name", ""), "type": e.get("type", "stalkerware"), "packages": pk,
                        "certificates": [c.upper() for c in (e.get("certificates") or []) if isinstance(c, str)]})
    return out


# --------------------------------------------------------------------- C2 / IOCs
TF_EXTRA = {"urls": [], "sha256": []}


def build_c2(stalk_yaml):
    domains, ips = {}, {}
    for e in stalk_yaml:
        c2 = e.get("c2") or {}
        for d in c2.get("domains") or []:
            if isinstance(d, str):
                domains[d.lower()] = {"src": "Echap", "tag": e.get("name", "stalkerware")}
        for ip in c2.get("ips") or []:
            if isinstance(ip, str):
                ips[ip] = {"src": "Echap", "tag": e.get("name", "stalkerware")}
    try:
        key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
        rows_all = []
        if key:
            req = urllib.request.Request("https://threatfox-api.abuse.ch/api/v1/", data=json.dumps({"query": "get_iocs", "days": 7}).encode(),
                                         headers={**UA, "Auth-Key": key, "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=90) as r:
                resp = json.loads(r.read().decode())
            print(f"  ThreatFox API: query_status={resp.get('query_status')!r}, data type={type(resp.get('data')).__name__}", file=sys.stderr)
            rows_all = resp.get("data") if isinstance(resp.get("data"), list) else []
        else:
            tf = get_json("https://threatfox.abuse.ch/export/json/recent/", timeout=60) or {}
            for _, rows in tf.items():
                rows_all += rows if isinstance(rows, list) else []
        n = 0
        for rows in [rows_all]:
            for r in rows:
                v, t = str(r.get("ioc_value") or r.get("ioc") or ""), r.get("ioc_type", "")
                if not v:
                    continue
                tag = (r.get("malware_printable") or r.get("threat_type") or "malware")[:40]
                if t == "domain":
                    domains[v.lower()] = {"src": "ThreatFox", "tag": tag}; n += 1
                elif t == "ip:port":
                    ips[v.split(":")[0]] = {"src": "ThreatFox", "tag": tag}; n += 1
                elif t == "url":
                    TF_EXTRA["urls"].append(re.sub(r"^https?://", "", v, flags=re.I).rstrip("/").lower())
                elif t == "sha256_hash":
                    TF_EXTRA["sha256"].append(v.upper())
                    if str(r.get("malware") or "").lower().startswith("apk."):   # Malpedia names: apk.hydra, win.lumma...
                        TF_EXTRA.setdefault("apk", []).append(v.upper())
        print(f"  ThreatFox: {n} IOCs", file=sys.stderr)
    except Exception as e:
        print(f"  ThreatFox skipped: {e}", file=sys.stderr)
    return {"domains": [{"d": k, **v} for k, v in domains.items()], "ips": [{"ip": k, **v} for k, v in ips.items()]}


APK_CAP, APK_MIN = 30000, 500   # phones get the Android list once it holds APK_MIN; before that, the mixed one


# Android families as MalwareBazaar names them, and tags its reporters use. Asked only while the list is short.
APK_FAMILIES = ["Hydra", "SpyNote", "Cerberus", "Anatsa", "TeaBot", "Ermac", "Hook", "Octo", "Coper", "GodFather", "Alien", "IRATA", "SpyMax", "Copybara", "BTMOB",
                "ToxicPanda", "Joker", "FluBot", "SharkBot", "Medusa", "Xenomorph", "Vultur", "BRATA", "AhMyth", "Triada", "Mamont", "Anubis", "Rafel", "Crocodilus", "TrickMo"]
APK_TAGS = ["apk", "android", "signed-apk", "SpyNote", "banker"]


# ---- the keys malware is signed with. A changed file has a new SHA-256, but the same author usually keeps the same key.
# Names for one line of malware that reporters use for each other, so one author is not counted as several.
FAMILY_LINE = {"Ermac": "Cerberus", "Hook": "Cerberus", "Alien": "Cerberus", "Coper": "Octo", "SpyMax": "SpyNote", "TeaBot": "Anatsa"}
# Lives inside other people's apps and in the system of cheap phones: its key can be an honest company's.
CERT_SKIP = {"Triada"}
# Keys published with Android's own source code (build/target/product/security): malware and honest apps both use them.
PUBLIC_KEYS = {"936eacbe07f201df", "b3998086d056cffa", "f2a73396bd38767a", "f2b98e6123572c4e", "fc6cb0d8a6fdd168", "12265aa5a599552b5eaf4e8224c7f69078bc3c8b",
               "1d82c820beb4bd63c3e9a381c1951c75bb1a7be7", "316246427ac953bcc11293eabfadeed873a589bd", "bde2adf8f2115a3e6da3a30dd1f386633457371",
               "58118218",   # "Anywhere Software", the ready-made key of the B4A app maker: 115 IRATA files on 2026-12-28, and any B4A user's app
               "231bc320"}   # 138 IRATA files, and the video app TVTap: passed around too
# Malware makers make their own key shortly before they use it. A key much older than the first malware found with it came with a tool.
CERT_OLD_DAYS = 730
# Ready-made keys whose serial is too common to name alone.
PUBLIC_IDS = {"1|20241105125239|20491030125239"}   # dpt.jks, inside the open-source packer luoyesiqiu/dpt-shell
# A name that says "made to try something": such keys come with tools and tutorials, and nothing shows whose they are.
CERT_PLAIN = re.compile(r"(my|the)?[ _.-]*(test|testing|debug|demo|sample|example|key\d*|testkey|android ?debug|unknown|dpt)", re.I)
CERT_CAP, CERT_SAMPLES, CERT_FAMILIES = 3000, 2, 3


def cert_id(c):
    """serial|from|to, the way the phone writes it (SignerId in horus-mobile). The source gives no fingerprint of the key.
    None for a key that says nothing about who signed: Android's public keys and the debug keys of developers' tools."""
    serial = str(c.get("serial_number") or "").lower().replace(":", "").lstrip("0")
    a, z = (re.sub(r"\D", "", str(c.get(k) or ""))[:14] for k in ("valid_from", "valid_to"))
    who = f"{c.get('subject_cn') or ''} {c.get('issuer_cn') or ''}".lower()
    if not re.fullmatch(r"[0-9a-f]{1,40}", serial) or len(a) != 14 or len(z) != 14 or serial in PUBLIC_KEYS or "android debug" in who:
        return None
    return f"{serial}|{a}|{z}"


def apk_certs(rows, old):
    """Keys that signed at least CERT_SAMPLES different APKs of one known family. A key found with CERT_FAMILIES families or more
    is one that is passed around (a public or a leaked key), so it proves nothing and is left out, also from yesterday's list."""
    seen, first, who = {}, {}, {}
    for x in rows:
        fam = str(x.get("signature") or "")
        if str(x.get("file_type") or "").lower() != "apk" or fam not in APK_FAMILIES:
            continue
        cs = x.get("code_sign")
        for c in cs if isinstance(cs, list) else [cs] if isinstance(cs, dict) else []:
            k = cert_id(c) if isinstance(c, dict) else None
            if k:
                seen.setdefault(k, {}).setdefault(fam, set()).add(str(x.get("sha256_hash") or "").lower())
                first[k] = min(first.get(k, "9999"), str(x.get("first_seen") or "9999")[:10])
                who[k] = str(c.get("subject_cn") or "")[:40]
    shared = {k for k, f in seen.items() if len({FAMILY_LINE.get(n, n) for n in f}) >= CERT_FAMILIES}
    # one sample of a skipped family is enough to leave a key out
    shared |= {k for k, f in seen.items() if CERT_SKIP & set(f)}

    shared |= PUBLIC_IDS | {k for k, n in who.items() if not n.strip() or CERT_PLAIN.fullmatch(n.strip())}

    def days(d):
        try:
            return dt.date.fromisoformat(d).toordinal()
        except ValueError:
            return None   # no date: nothing to compare, so the key is not trusted as evidence
    for k in seen:
        made, found = k.split("|")[1], days(first[k])
        if found is None or found - (days(f"{made[:4]}-{made[4:6]}-{made[6:8]}") or 0) > CERT_OLD_DAYS:
            shared.add(k)
    out = {}
    for k, f in seen.items():
        fam, files = max(f.items(), key=lambda kv: (len(kv[1]), kv[0]))
        if k not in shared and len(files) >= CERT_SAMPLES:
            out[k] = {"k": k, "f": fam, "n": len(set().union(*f.values()))}
    for x in old or []:
        if x.get("k") not in shared and x["k"].split("|")[0] not in PUBLIC_KEYS:
            out.setdefault(x["k"], x)
    top = sorted(out.values(), key=lambda x: (-x["n"], x["k"]))[:CERT_CAP]
    print(f"  Malware signing keys: {len(top)} of {len(seen)} seen, {len(shared)} shared, old or nameless ones left out", file=sys.stderr)
    for x in top[:60]:   # public facts, for the person who reviews the list
        print(f"    key {x['k']} {x['f']} {x['n']} files, name: {who.get(x['k'], '(from the last list)')}", file=sys.stderr)
    return top


def apk_hashes(fetch, key, extra, old, full=None, keep=None, weekly=False):
    """SHA-256 of Android malware, newest first. A phone only ever compares APK files, so Windows samples were wasted room:
    on 2026-12-26 the mixed list was at its cap of 30,000. [full] reads MalwareBazaar's whole index, once, to start the list.
    [keep] collects the rows for apk_certs; [weekly] asks for the families again even when the list is long."""
    new = [h.upper() for h in extra or []]
    if key:
        def ask(q):
            t = fetch("https://mb-api.abuse.ch/api/v1/", data=q.encode())
            try:
                r = json.loads(t) if t else {}
                rows = r.get("data") if isinstance(r.get("data"), list) else []
                if keep is not None:
                    keep.extend(rows)   # not +=: that would make it a new local name
            except Exception as e:
                print(f"  MalwareBazaar APK list parse: {e}", file=sys.stderr); rows, r = [], {}
            got = [(str(x.get("first_seen") or ""), str(x.get("sha256_hash") or "").upper()) for x in rows if str(x.get("file_type") or "").lower() == "apk"]
            print(f"    {q}: {len(got)} APKs of {len(rows)} ({r.get('query_status')})", file=sys.stderr)
            return got
        found = ask("query=get_file_type&file_type=apk&limit=1000")
        today = len(found)
        if len(old) < 5000 or weekly:
            # one day's answer is about a hundred files: start the list from the known families
            for q in [f"query=get_siginfo&signature={f}&limit=1000" for f in APK_FAMILIES] + [f"query=get_taginfo&tag={t}&limit=1000" for t in APK_TAGS]:
                found += ask(q)
        new += [h for _, h in sorted(dict.fromkeys(found), key=lambda x: x[0], reverse=True)]
        if not today:
            print("STALE: no Android malware fingerprints came today, keeping yesterday's", file=sys.stderr)
        if len(old) < 5000 and full:
            try:
                new += full()
            except Exception as e:
                print(f"  MalwareBazaar full index skipped: {type(e).__name__}", file=sys.stderr)   # the address holds the key
    out = [h for h in dict.fromkeys(new + list(old)) if re.fullmatch(r"[0-9A-F]{64}", h)][:APK_CAP]
    print(f"  Android malware SHA-256: {len(out)} ({len(old)} carried over)", file=sys.stderr)
    return out


def apk_rows(lines):
    """SHA-256 of the rows whose file type is apk, newest first (the index is sorted by time)."""
    rows = []
    for r in csv.reader((l for l in lines if not l.startswith("#")), skipinitialspace=True):
        r = [c.strip().strip('"') for c in r]
        h = next((c for c in r if re.fullmatch(r"[0-9a-fA-F]{64}", c)), "")
        if h and "apk" in [c.lower() for c in r[3:9]]:
            rows.append((r[0], h.upper()))
    return [h for _, h in sorted(rows, reverse=True)]


def bazaar_full_apk(key):
    """The whole index, zipped or plain. Its address is only shown after signing in, so the likely ones are tried."""
    import tempfile, zipfile
    for name in ("full.csv", "full.csv.zip", "full.zip"):
        with tempfile.TemporaryFile() as f:
            try:
                req = urllib.request.Request(f"https://mb-api.abuse.ch/v2/files/exports/{key}/{name}", headers={**UA, "Auth-Key": key})
                with urllib.request.urlopen(req, timeout=300) as r:
                    while chunk := r.read(1 << 20):
                        f.write(chunk)
                        if f.tell() > 2 << 30:
                            raise ValueError("too large")
                size = f.tell(); f.seek(0); zipped = f.read(2) == b"PK"; f.seek(0)
                if zipped:
                    z = zipfile.ZipFile(f); g = z.open(z.namelist()[0])
                else:
                    g = f
                out = apk_rows(io.TextIOWrapper(g, "utf-8", "replace"))
                print(f"  MalwareBazaar {name}: {size >> 10} KB, zipped={zipped}, {len(out)} APKs", file=sys.stderr)
                if out:
                    return out
            except Exception as e:
                print(f"  MalwareBazaar {name}: {type(e).__name__} {getattr(e, 'code', '')}", file=sys.stderr)   # the address holds the key
    return []


# Windows families as MalwareBazaar names them: thieves of passwords and accounts, remote control, loaders and ransomware.
WIN_FAMILIES = ["AgentTesla", "Formbook", "RedLineStealer", "LummaStealer", "StealC", "Vidar", "RaccoonStealer", "Rhadamanthys", "SnakeKeylogger", "LokiBot", "AZORult",
                "RemcosRAT", "AsyncRAT", "njrat", "XWorm", "QuasarRAT", "DCRat", "NanoCore", "VenomRAT", "NetSupport", "GuLoader", "SmokeLoader", "Amadey", "PureLogsStealer",
                "Qakbot", "Emotet", "IcedID", "LockBit", "Phobos", "Stop", "CoinMiner", "Ramnit", "Neshta"]
SHORT_CAP = 400_000   # 8 bytes each: 3.2 MB in the full pack. The phone pack does not carry it


def short_hashes(new, prev, old_list):
    """Every fingerprint seen so far, newest first, as the first 8 bytes of each SHA-256. The list of whole fingerprints stops at 30,000,
    so each new one pushed an old one out. Two different files share 8 bytes once in 18 quintillion: with 400,000 listed, a computer
    with a million files has a chance of about 1 in 46 million of one wrong match. [prev]: yesterday's; [old_list] starts the first one."""
    raw = base64.b64decode((prev or {}).get("b64") or "")
    old = [raw[i:i + 8] for i in range(0, len(raw) - len(raw) % 8, 8)]
    keep = [bytes.fromhex(h[:16]) for h in list(new) + list(old_list) if re.fullmatch(r"[0-9A-Fa-f]{64}", h)]
    out = list(dict.fromkeys(keep + old))[:SHORT_CAP]
    print(f"  Malware fingerprints, short form: {len(out)} ({len(old)} carried over)", file=sys.stderr)
    return {"n": len(out), "bytes": 8, "b64": base64.b64encode(b"".join(out)).decode()}


def windows_hashes(fetch):
    """SHA-256 of the known Windows families, up to 1,000 each. Asked once a week."""
    out = []
    for f in WIN_FAMILIES:
        try:
            r = json.loads(fetch("https://mb-api.abuse.ch/api/v1/", data=f"query=get_siginfo&signature={f}&limit=1000".encode()) or "{}")
            got = [str(x.get("sha256_hash") or "").upper() for x in (r.get("data") if isinstance(r.get("data"), list) else [])]
        except Exception as e:
            print(f"  MalwareBazaar {f}: {type(e).__name__}", file=sys.stderr); got = []
        print(f"    {f}: {len(got)}", file=sys.stderr)
        out += [h for h in got if re.fullmatch(r"[0-9A-F]{64}", h)]
    return out


def build_malware(extra_hashes=None, extra_urls=None, extra_apk=None):
    """abuse.ch URLhaus (malware URLs) + MalwareBazaar (recent SHA-256). Both CC0, need ABUSECH_AUTH_KEY."""
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    hdr = {**UA, **({"Auth-Key": key} if key else {})}

    def safe(u):
        return u.replace(key, "<key>") if key else u

    def fetch(url, data=None):
        try:
            req = urllib.request.Request(url, headers=hdr, data=data)
            with urllib.request.urlopen(req, timeout=120) as r:
                body = r.read()
                if body[:2] == b"PK":  # zipped export
                    import io, zipfile
                    z = zipfile.ZipFile(io.BytesIO(body))
                    body = z.read(z.namelist()[0])
                text = body.decode("utf-8", "replace")
                print(f"  GET {safe(url)} -> {r.status}, {len(text)} chars", file=sys.stderr)
                return text
        except urllib.error.HTTPError as e:
            print(f"  GET {safe(url)} -> HTTP {e.code}", file=sys.stderr)
        except Exception as e:
            print(f"  GET {safe(url)} -> {type(e).__name__}: {e}", file=sys.stderr)
        return None

    urls, hashes = set(extra_urls or []), set(extra_hashes or [])
    # URLhaus: API v1 recent URLs (Auth-Key header)
    t = fetch("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/") if key else None
    if t:
        try:
            for u in json.loads(t).get("urls") or []:
                if u.get("url_status") != "offline" and u.get("url"):
                    urls.add(re.sub(r"^https?://", "", u["url"], flags=re.I).rstrip("/").lower())
        except Exception as e:
            print(f"  URLhaus parse: {e}", file=sys.stderr)
    # MalwareBazaar: recent SHA-256 export (key in path), then API v1 as a fallback
    got = False
    if key:
        for u in (f"https://mb-api.abuse.ch/malwarebazaar/v2/files/exports/{key}/sha256_recent.txt",
                  f"https://mb-api.abuse.ch/v2/files/exports/{key}/sha256_recent.txt",
                  f"https://api.spamhaus.com/malwarebazaar/v2/files/exports/{key}/sha256_recent.txt",
                  f"https://mb-api.abuse.ch/files/exports/{key}/sha256_recent.txt"):
            t = fetch(u)
            if t:
                n0 = len(hashes)
                for line in t.splitlines():
                    line = line.strip().strip('"').upper()
                    if re.fullmatch(r"[0-9A-F]{64}", line):
                        hashes.add(line)
                if len(hashes) > n0:
                    got = True
                    break
        if not got:
            t = fetch("https://mb-api.abuse.ch/api/v1/", data=b"query=get_recent&selector=time")
            try:
                for x in (json.loads(t).get("data") or []) if t else []:
                    if x.get("sha256_hash"):
                        hashes.add(x["sha256_hash"].upper())
            except Exception as e:
                print(f"  MalwareBazaar parse: {e}", file=sys.stderr)
    # keep what earlier daily packs collected, so the list grows instead of covering only 48 hours
    pm = prev_pack().get("malware") or {}
    old_u, old_h = pm.get("urls") or [], pm.get("sha256") or []
    new_u = sorted(urls); new_h = sorted(hashes)
    urls = list(dict.fromkeys(new_u + [u for u in old_u if u not in urls]))[:20000]
    hashes = list(dict.fromkeys(new_h + [h for h in old_h if h not in hashes]))[:30000]
    print(f"  carried over from the previous pack: {len(old_u)} URLs, {len(old_h)} hashes", file=sys.stderr)
    print(f"  Malware URLs: {len(urls)}, SHA-256: {len(hashes)}", file=sys.stderr)
    rows, old_apk = [], pm.get("apk") or []
    ask_all = len(old_apk) < 5000 or dt.date.today().weekday() == 0
    apk = apk_hashes(fetch, key, extra_apk, old_apk, (lambda: bazaar_full_apk(key)) if key else None, rows, ask_all)
    # judged only when all the families were asked: one day's files cannot show that a key is shared
    certs = apk_certs(rows, pm.get("certs")) if ask_all else apk_certs([], pm.get("certs"))
    prev_short = pm.get("short") or {}
    fam = windows_hashes(fetch) if key and (not prev_short or dt.date.today().weekday() == 0) else []
    short = short_hashes(new_h + fam + apk, prev_short, old_h)
    return {"urls": urls, "sha256": hashes, "short": short, "apk": apk, "certs": certs}


_PREV = None


def phone_hashes(mal):
    apk = mal.get("apk") or []
    return apk if len(apk) >= APK_MIN else mal.get("sha256", [])


def prev_pack():
    """The pack published last time (PREV_PACK), so a source that is down today keeps yesterday's data.
    Used only when its signature (PREV_SIG) checks out with the signing key's public half: data that is
    re-signed today must be data that was signed before."""
    global _PREV
    if _PREV is not None:
        return _PREV
    _PREV = {}
    p, sp = os.environ.get("PREV_PACK", ""), os.environ.get("PREV_SIG", "")
    pem = os.environ.get("HORUS_INTEL_KEY", "").encode()
    if not (p and sp and pem and os.path.exists(p) and os.path.exists(sp)):
        return _PREV
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        data = open(p, "rb").read()
        pub = serialization.load_pem_private_key(pem, password=None).public_key()
        pub.verify(base64.b64decode(open(sp, "rb").read().strip()), data, padding.PKCS1v15(), hashes.SHA256())
        _PREV = json.loads(data.decode("utf-8-sig"))
    except Exception as e:
        print(f"  previous pack not used (signature or format): {e}", file=sys.stderr)
    return _PREV


# --------------------------------------------------------------------- mercenary spyware (MVT)
def build_mercenary():
    """MVT indicators index (MIT) -> each listed STIX2 file: Pegasus, Predator, RCS Lab, Hermit and others.
    Returns (stalkerware-style entries with Android package names, C2 domains, names of the sets)."""
    idx = yaml.safe_load(get(f"{GH}/mvt-project/mvt-indicators/main/indicators.yaml").decode("utf-8"))
    apps, doms, names = [], {}, []
    for ind in idx.get("indicators") or []:
        g = ind.get("github") or {}
        if ind.get("type") != "github" or not g.get("path") or g.get("repo") == "stalkerware-indicators":
            continue  # stalkerware already comes straight from Echap
        name = re.sub(r"\s*Indicators of Compromise\s*$", "", ind.get("name", "spyware")).strip()[:60]
        try:
            raw = get(f"{GH}/{g['owner']}/{g['repo']}/{g.get('branch', 'main')}/{g['path']}", timeout=90)
            stix = json.loads(raw.decode("utf-8", "replace")) if raw else {}
        except Exception as e:
            print(f"  MVT {name}: skipped ({e})", file=sys.stderr)
            continue
        pk, nd = set(), 0
        for o in stix.get("objects") or []:
            if o.get("type") != "indicator":
                continue
            for m in re.finditer(r"(domain-name:value|app:id)\s*=\s*'([^']+)'", o.get("pattern", "")):
                k, v = m.group(1), m.group(2).strip()
                if k == "domain-name:value" and "." in v:
                    doms[v.lower().rstrip(".")] = {"src": "MVT", "tag": name[:40]}; nd += 1
                elif k == "app:id" and re.match(r"^[A-Za-z][\w]*(\.[\w]+)+$", v):
                    pk.add(v)
        if pk:
            apps.append({"name": name, "type": "mercenary", "packages": sorted(pk), "certificates": []})
        names.append(name)
        print(f"  MVT {name}: {len(pk)} apps, {nd} domains", file=sys.stderr)
    return apps, doms, names


# --------------------------------------------------------------------- phishing (Bloom filter)
def bloom(items, p=1e-4):
    """Bloom filter shared with the apps: SHA-256 of the item, h1 = bytes 0-7, h2 = bytes 8-15 (big-endian),
    bit j = (h1 mod m + i * (h2 mod m)) mod m for i in 0..k-1; bit j is (byte j>>3, mask 1 << (j & 7))."""
    n = max(1, len(items))
    m = int(-n * math.log(p) / (math.log(2) ** 2)) // 8 * 8 + 8
    k = max(1, round(m / n * math.log(2)))
    bits = bytearray(m // 8)
    for it in items:
        h = hashlib.sha256(it.encode("utf-8")).digest()
        a, b = int.from_bytes(h[:8], "big") % m, int.from_bytes(h[8:16], "big") % m
        for i in range(k):
            j = (a + i * b) % m
            bits[j >> 3] |= 1 << (j & 7)
    return {"m": m, "k": k, "n": len(items), "bits": base64.b64encode(bytes(bits)).decode()}


def bloom_has(f, item):
    m, k, bits = f["m"], f["k"], base64.b64decode(f["bits"])
    h = hashlib.sha256(item.encode("utf-8")).digest()
    a, b = int.from_bytes(h[:8], "big") % m, int.from_bytes(h[8:16], "big") % m
    return all(bits[((a + i * b) % m) >> 3] & (1 << (((a + i * b) % m) & 7)) for i in range(k))


PHISH_KEEP_DAYS = 30     # a domain seen in the fresh feed stays in the filter this long
PHISHDB_MAX_AGE = 120    # Phishing.Database is dropped once its last update is older than this
PHISHDB_MIN = 100_000    # fewer than this from Phishing.Database means its files moved or broke (392,746 on 2026-12-21)
DESTROY_MIN = 30_000     # the same for destroylist (128,959 on 2026-12-23)
MAX_DROP = 0.5           # a pack that loses more than this share of yesterday's phishing domains is not built
STALE_DAYS = 3           # a source older than this is reported (build log line starting "STALE:")


def _domains(text):
    out = set()
    for l in (text or b"").decode("utf-8", "ignore").splitlines():
        l = l.strip().lower()
        if not l or l.startswith("#") or " " in l:
            continue
        l = re.sub(r"^[a-z]+://", "", l).split("/")[0].split(":")[0].rstrip(".")
        if "." in l and re.match(r"^[a-z0-9.\-]+$", l):
            out.add(l)
    return out


def _last_commit_age(repo, path):
    """Days since the last commit that touched path, from the GitHub API (None if unknown)."""
    hdr = dict(UA)
    if os.environ.get("GITHUB_TOKEN"):
        hdr["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    try:
        url = f"https://api.github.com/repos/{repo}/commits?path={path}&per_page=1"
        with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=30) as r:
            when = json.loads(r.read())[0]["commit"]["committer"]["date"]
        return (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(when.replace("Z", "+00:00"))).days
    except Exception as e:
        print(f"  could not read the age of {repo}/{path}: {e}", file=sys.stderr)
        return None


def load_phish_state(prev):
    """Domains seen in the fresh feed over the last PHISH_KEEP_DAYS, with the day each was first seen.
    Kept as a release asset (PHISH_STATE) next to the pack. It is used only when its SHA-256 matches the
    one recorded in yesterday's pack, and that pack is used only when its signature checks out, so
    nobody who can upload release files can slip domains in."""
    path, want = os.environ.get("PHISH_STATE", ""), (prev.get("phishingState") or {}).get("sha256")
    if not (path and want and os.path.exists(path)):
        return {}
    raw = open(path, "rb").read()
    if hashlib.sha256(raw).hexdigest() != want:
        print("  phish state ignored: SHA-256 does not match yesterday's signed pack", file=sys.stderr)
        return {}
    try:
        return dict(json.loads(raw.decode("utf-8")).get("domains", {}))
    except Exception as e:
        print(f"  phish state ignored: {e}", file=sys.stderr)
        return {}


PHISHDB = "Phishing-Database/Phishing.Database"
DESTROY = "phishdestroy/destroylist"


def phishdb_domains():
    """(domains, age in days) of Phishing.Database (MIT). Its active list is cut into numbered files, named in a manifest."""
    base = f"{GH}/{PHISHDB}/master/phishing-domains-ACTIVE/"
    names = [n.strip() for n in must_get(base + "phishing-domains-ACTIVE.manifest.txt").decode("utf-8", "ignore").splitlines() if n.strip()]
    bad = [n for n in names if not re.fullmatch(r"phishing-domains-ACTIVE\d{1,3}\.txt", n)]
    if bad or not names:
        raise RuntimeError(f"Phishing.Database manifest is not what it was: {(bad or ['empty'])[0][:80]}")
    out = set()
    for n in dict.fromkeys(names):
        out |= _domains(must_get(base + n, timeout=240))
    if len(out) < PHISHDB_MIN:
        raise RuntimeError(f"Phishing.Database gave only {len(out)} domains")
    return out, _last_commit_age(PHISHDB, "phishing-domains-ACTIVE")


def destroylist_domains(popular=None):
    """destroylist (MIT): its own reviewed list, only the domains that still resolve. The much bigger community list beside it
    is not used: it carries whole hosting platforms and tedata.net.eg. A site many people visit is left out (433 of
    128,959 on 2026-12-23, such as telegram.im): one wrong warning about a site people know costs more trust than it saves."""
    out = _domains(must_get(f"{GH}/{DESTROY}/main/dns/active_domains.txt", timeout=240))
    if len(out) < DESTROY_MIN:
        raise RuntimeError(f"destroylist gave only {len(out)} domains")
    bare = lambda d: d[4:] if d.startswith("www.") else d
    return {d for d in out if bare(d) not in (popular or ()) and bare(d) not in FREE_HOSTS and not d.endswith(".gov.eg")}


def crux_hosts():
    from urllib.parse import urlsplit
    t = gzip.decompress(must_get(f"{GH}/zakird/crux-top-lists/main/data/global/current.csv.gz", timeout=240)).decode("utf-8", "ignore")
    out = {(urlsplit(l.split(",")[0]).hostname or "").removeprefix("www.") for l in t.splitlines() if "://" in l}
    if len(out) < 500_000:
        raise RuntimeError(f"CrUX gave only {len(out)} sites")
    return out


def community_file():
    try:
        return json.load(open(os.path.join(HERE, "community.json"), encoding="utf-8"))
    except FileNotFoundError:
        return {}


def confirmed_lookalikes():
    """Addresses from brand_watch.py that the owner confirmed in Studio. No user reported them, so they join the phishing
    list; "Horus Shield users reported this site" would not be true."""
    return _domains("\n".join(str(x.get("d", "")) for x in community_file().get("domains", []) if x.get("src") == "watch").encode())


def build_phishing(prev, out_dir):
    """Phishing domains as a Bloom filter, from three sources:
      * phishunt.io (CC0 1.0, rebuilt hourly from Certificate Transparency, Google Safe Browsing, urlscan.io,
        OpenPhish, PhishTank and TweetFeed). Its feed covers the last 24 hours, so every domain seen is kept
        for PHISH_KEEP_DAYS in a small state file.
      * Phishing.Database (MIT), while its last update is younger than PHISHDB_MAX_AGE days.
      * destroylist (MIT), its live primary list without popular sites.
    One source may fail: the other two still make a pack, and a STALE line says so. If the total then falls by more than
    MAX_DROP from yesterday's, this raises and main() keeps yesterday's filter. ACCEPT_DROP=1 (the workflow's own
    input) is how the owner says a smaller list is right. Returns (bloom, info)."""
    today = dt.date.today().isoformat()
    cutoff = (dt.date.today() - dt.timedelta(days=PHISH_KEEP_DAYS)).isoformat()
    state = {d: s for d, s in load_phish_state(prev).items() if s >= cutoff}
    info = {"sources": {}}

    try:
        fresh = _domains(get("https://phishunt.io/blocklist/domains.txt", timeout=120))
    except Exception as e:
        print(f"  phishunt.io failed: {e}", file=sys.stderr)
        fresh = set()
    if len(fresh) < 100:
        print(f"STALE: phishunt.io gave only {len(fresh)} domains today; keeping the last {PHISH_KEEP_DAYS} days", file=sys.stderr)
    for d in fresh:
        state.setdefault(d, today)
    info["sources"]["phishunt"] = {"today": len(fresh), "kept": len(state)}

    db, age = set(), None
    try:
        db, age = phishdb_domains()
        if age is not None and age > STALE_DAYS:
            print(f"STALE: Phishing.Database was last updated {age} days ago", file=sys.stderr)
        if age is not None and age > PHISHDB_MAX_AGE:
            db = set()
    except Exception as e:
        print(f"STALE: Phishing.Database failed: {e}", file=sys.stderr)
    info["sources"]["phishingDatabase"] = {"ageDays": age, "domains": len(db)}

    ds = set()
    try:
        ds = destroylist_domains(crux_hosts())
    except Exception as e:
        print(f"STALE: destroylist failed: {e}", file=sys.stderr)
    info["sources"]["destroylist"] = {"domains": len(ds)}

    own = confirmed_lookalikes()
    doms = sorted(set(state) | db | ds | own)
    before = int((prev.get("phishing") or {}).get("n") or 0)
    if len(doms) < 1000:
        raise RuntimeError(f"only {len(doms)} phishing domains")
    if len(doms) < before * (1 - MAX_DROP) and os.environ.get("ACCEPT_DROP") != "1":
        raise RuntimeError(f"phishing domains fell from {before} to {len(doms)}")
    f = bloom(doms)
    assert all(bloom_has(f, d) for d in doms[:: max(1, len(doms) // 500)])

    raw = json.dumps({"v": 1, "domains": dict(sorted(state.items()))}, separators=(",", ":")).encode("utf-8")
    open(os.path.join(out_dir, "phish-state.json"), "wb").write(raw)
    info["state"] = {"sha256": hashlib.sha256(raw).hexdigest(), "n": len(state)}
    print(f"  Phishing: {len(doms)} domains (phishunt today {len(fresh)}, kept {len(state)}; "
          f"Phishing.Database {len(db)}, age {age} days; destroylist {len(ds)}), Bloom {f['m'] // 8 // 1024} KB, k={f['k']}", file=sys.stderr)
    return f, info


# Phones look up a link's registrable domain, computed like UrlCheck.registrable() in horus-mobile (keep the two in sync).
POP_SLD = {"com", "co", "net", "org", "gov", "edu", "ac", "sci", "eun", "mil", "info", "name"}
# UrlCheck.freeHosts in horus-mobile: a site on free hosting is never "well known", however many people visit it.
FREE_HOSTS = ("web.app", "firebaseapp.com", "pages.dev", "workers.dev", "github.io", "netlify.app", "vercel.app", "blogspot.com", "weebly.com",
    "wixsite.com", "000webhostapp.com", "glitch.me", "r2.dev", "ngrok-free.app", "ngrok.io", "duckdns.org", "trycloudflare.com", "herokuapp.com",
    "repl.co", "replit.app", "godaddysites.com", "webflow.io", "square.site", "sites.google.com", "forms.gle", "my.canva.site", "azurefd.net",
    "azurewebsites.net", "azurestaticapps.net", "gitbook.io", "gitlab.io", "framer.website", "framer.app", "bolt.host", "craftum.io", "dpdns.org",
    "ccwu.cc", "onrender.com", "fly.dev", "surge.sh", "carrd.co", "mystrikingly.com", "wordpress.com", "jimdosite.com", "weeblysite.com", "ipfs.io",
    "dweb.link", "w3s.link", "on-fleek.app", "4everland.app", "tilda.ws", "webnode.page", "site123.me", "softr.app", "typedream.app",
    "firebasestorage.app", "serv00.net", "jimdofree.com", "appspot.com", "hs-sites.com", "hs-sites-eu1.com", "webcindario.com", "genial.ly",
    "cloudapp.azure.com", "tw1.ru", "pp.ru", "ucoz.net", "narod.ru")
POPULAR_INLINE = 100_000   # the first part of the list, kept inside the daily pack for app versions that do not read popular.bin


def pop_reg(h):
    l = [x for x in h.split(".") if x]
    if len(l) <= 2:
        return h
    if len(l[-1]) == 2 and l[-2] in POP_SLD:
        return ".".join(l[-3:])
    return l[-2] + "." + l[-1]


def popular_domains(crux_csv: str, majestic_csv: str):
    """Registrable domains of the sites people visit, most visited first: Chrome UX Report top 1M origins (Google, CC BY 4.0,
    via zakird/crux-top-lists), then the Majestic Million (CC BY 3.0). Both allow commercial use with credit. Tranco is not
    used: its default list mixes in Cloudflare Radar data under CC BY-NC 4.0 (non-commercial only)."""
    from urllib.parse import urlsplit
    out, seen = [], set()

    def add(h):
        h = (h or "").strip().lower().rstrip(".")
        if h.startswith("www."):
            h = h[4:]
        if "." not in h or h.replace(".", "").isdigit():
            return
        if any(h == f or h.endswith("." + f) for f in FREE_HOSTS):
            return
        r = pop_reg(h)
        if r not in seen:
            seen.add(r)
            out.append(r)
    for l in crux_csv.splitlines():
        o = l.split(",")[0]
        if "://" in o:
            add(urlsplit(o).hostname)
    n_crux = len(out)
    rows = majestic_csv.splitlines()
    col = rows[0].split(",").index("Domain") if rows else 0
    for l in rows[1:]:
        p = l.split(",")
        if len(p) > col:
            add(p[col])
    return out, n_crux


def build_popular(prev, out_dir):
    """The "popular" list, rebuilt once a month as popular.bin: the raw bits of a Bloom filter (same layout as bloom()).
    Its month, SHA-256, m, k and n go into the signed pack as popularFile, so a phone downloads it only when it changes
    and uses it only when the hash matches. Phones use it only to call a site "well known" (with no other warning sign
    and an old domain); it never hides a warning. Returns (popularFile, inline Bloom for older app versions)."""
    month = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")
    meta = prev.get("popularFile") or {}
    if meta.get("month") == month and meta.get("sha256"):
        return meta, prev.get("popular") or {}        # this month's popular.bin is already on the release
    crux = gzip.decompress(get(f"{GH}/zakird/crux-top-lists/main/data/global/current.csv.gz", timeout=240)).decode("utf-8", "ignore")
    maj = get("https://downloads.majestic.com/majestic_million.csv", timeout=240).decode("utf-8", "ignore")
    doms, n_crux = popular_domains(crux, maj)
    if n_crux < 500_000 or len(doms) - n_crux < 100_000:
        raise RuntimeError(f"too few popular domains (CrUX {n_crux}, Majestic {len(doms) - n_crux})")
    f = bloom(doms)
    raw = base64.b64decode(f["bits"])
    open(os.path.join(out_dir, "popular.bin"), "wb").write(raw)
    meta = {"month": month, "sha256": hashlib.sha256(raw).hexdigest(), "m": f["m"], "k": f["k"], "n": f["n"], "bytes": len(raw),
            "crux": n_crux, "majestic": len(doms) - n_crux}
    print(f"  popular.bin: {len(doms)} domains (CrUX {n_crux}, Majestic {len(doms) - n_crux}), {len(raw) // 1024} KB, k={f['k']}", file=sys.stderr)
    return meta, bloom(doms[:POPULAR_INLINE])


def build_oui():
    d = get_json(f"{GH}/silverwind/oui-data/master/index.json", timeout=120)
    out = {}
    for k, v in d.items():
        if len(k) == 6:
            out[k.upper()] = str(v).split("\n")[0].strip()[:28]
    return out


# Egyptian banks and wallets: a sideloaded app whose package name carries one of these
# brands is almost always a fake (official apps come from an app store).
FINANCE_EG = [
    ("InstaPay", r"instapay|\bipn\b"), ("Vodafone Cash", r"vodafone.?cash|vfcash|vf\.?cash"), ("Orange Cash", r"orange.?(cash|money)"),
    ("Etisalat / e& Cash", r"etisalat.?cash|\becash\b|eand.?money"), ("WE Pay", r"\bwe.?pay\b"), ("Fawry", r"fawry"), ("valU", r"\bvalu\b"),
    ("Meeza", r"meeza"), ("CIB", r"\bcib\b|cibeg"), ("Banque Misr", r"banque.?misr|banquemisr|\bbm\.?online"), ("National Bank of Egypt", r"\bnbe\b|alahly|ahly.?bank"),
    ("QNB", r"\bqnb\b"), ("AAIB", r"\baaib\b"), ("Telda", r"telda"), ("Khazna", r"khazna"), ("Paymob", r"paymob"), ("Banque du Caire", r"banque.?du.?caire|bdc.?mobile"),
]


CHROMIUM_APPS = ("com.android.chrome", "com.google.android.webview", "com.microsoft.emmx")
CHROMIUM_WAIT = 21   # days: phones get a new Chrome over a week or two


def chromium_floors(kev, today=None):
    """Phone browsers built on Chromium: the newest flaw CISA lists as used in attacks, and the main version that fixed it.
    Only the main number is used, because the last ones differ between phones and computers."""
    today = today or dt.date.today()
    best = None
    for r in next((a["ranges"] for a in kev.get("apps", []) if a["name"] == "Google Chrome"), []):
        n = vulns.nums(r.get("versionEndExcluding"))
        if n and str(r.get("dateAdded") or "9999")[:10] <= (today - dt.timedelta(days=CHROMIUM_WAIT)).isoformat():
            best = max(best or (0,), (n[0], r["dateAdded"][:7], r["cve"]))
    if not best or best[0] < 100:
        return []
    return [{"pkg": p, "minName": f"{best[0]}.0", "fixed": best[1], "ref": f"{best[2]}, CISA KEV", "smsOnly": False, "zeroClick": False, "exploited": True} for p in CHROMIUM_APPS]


def app_floors():
    """app_floors.json, reviewed by hand: the fields phones read (Doors.kt in horus-mobile). A broken file stops the build."""
    out = []
    for x in json.load(open(os.path.join(HERE, "app_floors.json"), encoding="utf-8"))["apps"]:
        code, name = x.get("min"), x.get("minName")
        good = (isinstance(code, int) and code > 0 and name is None) or (code is None and re.fullmatch(r"\d+(\.\d+){1,4}", str(name)))
        if not re.fullmatch(r"[A-Za-z]\w*(\.[A-Za-z]\w*)+", x["pkg"]) or not good:
            raise RuntimeError(f"app_floors.json: bad entry {x}")
        out.append({k: x[k] for k in ("pkg", "min", "minName", "fixed", "ref", "smsOnly", "zeroClick", "exploited") if k in x})
    return out


# --------------------------------------------------------------------- sign
def sign(data: bytes, pem: bytes) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    key = serialization.load_pem_private_key(pem, password=None)
    return base64.b64encode(key.sign(data, padding.PKCS1v15(), hashes.SHA256())).decode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="out")
    ap.add_argument("--key", default=os.path.join(HERE, "keys", "horus-intel-private.pem"))
    ap.add_argument("--no-epss", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    print("KEV + NVD...", file=sys.stderr)
    kev = build_kev(not a.no_epss)
    print("EOL...", file=sys.stderr)
    eol = build_eol()
    print("Windows...", file=sys.stderr)
    win = {"cycles": build_windows_cycles(), "builds": build_windows_builds()}
    print("Flaws in Windows and common programs (NVD)...", file=sys.stderr)
    prev = prev_pack()
    try:
        vuln_apps, win["used"] = vulns.build(get)
        if len(vuln_apps) < 20 or not win["used"]:
            raise RuntimeError(f"only {len(vuln_apps)} programs and {len(win['used'])} Windows builds")
    except Exception as e:
        print(f"STALE: NVD flaw list failed, keeping yesterday's: {e}", file=sys.stderr)
        vuln_apps, win["used"] = prev.get("vuln_apps") or [], (prev.get("windows") or {}).get("used") or {}
    print("LOLDrivers...", file=sys.stderr)
    drv = build_drivers()
    print("Stalkerware...", file=sys.stderr)
    stalk = build_stalkerware()
    print("C2 / OUI...", file=sys.stderr)
    c2 = build_c2(STALK_YAML)
    oui = build_oui()
    print("Malware URLs / hashes...", file=sys.stderr)
    mal = build_malware(TF_EXTRA["sha256"], TF_EXTRA["urls"], TF_EXTRA.get("apk"))
    prev = prev_pack()
    print("Android patch levels (OSV) + attestation revocations...", file=sys.stderr)
    spl_counts, revoked = prev.get("android_spl_counts") or {}, prev.get("attest_revoked") or []
    try:
        by_cve, spl_counts = android_exposure.build_spl(get(android_exposure.OSV_ANDROID, timeout=300))
        n = android_exposure.attach(kev.get("android", []), by_cve)
        # a known fact from Google's February 2025 bulletin: if this ever fails, the parsing is wrong, not the data
        assert by_cve.get("CVE-2024-53104", {}).get("spl") == "2025-02-05", "OSV Android parsing check failed"
        print(f"  {len(by_cve)} CVEs with a patch level, {n} of {len(kev.get('android', []))} exploited Android flaws matched", file=sys.stderr)
    except Exception as e:
        print(f"STALE: OSV Android failed, keeping yesterday's patch levels: {e}", file=sys.stderr)
        old = {k["cve"]: k for k in prev.get("kev", {}).get("android", []) if k.get("spl")}
        for k in kev.get("android", []):
            if k["cve"] in old:
                k["spl"] = old[k["cve"]]["spl"]
                if old[k["cve"]].get("splPixel"):
                    k["splPixel"] = True
    try:
        revoked = android_exposure.revoked_serials(get_json(android_exposure.ATTEST_STATUS))
        print(f"  {len(revoked)} revoked attestation certificates", file=sys.stderr)
    except Exception as e:
        print(f"STALE: attestation status failed, keeping yesterday's: {e}", file=sys.stderr)
    print("Mercenary spyware (MVT)...", file=sys.stderr)
    try:
        merc_apps, merc_doms, merc_names = build_mercenary()
    except Exception as e:
        print(f"  MVT failed, keeping yesterday's: {e}", file=sys.stderr)
        merc_apps = [x for x in prev.get("stalkerware", []) if x.get("type") == "mercenary"]
        merc_doms = {x["d"]: {"src": "MVT", "tag": x.get("tag", "spyware")} for x in prev.get("c2", {}).get("domains", []) if x.get("src") == "MVT"}
        merc_names = prev.get("stats", {}).get("mercenarySets", [])
    stalk += merc_apps
    known = {x["d"] for x in c2["domains"]}
    c2["domains"] += [{"d": d, **v} for d, v in merc_doms.items() if d not in known]
    print("Phishing domains...", file=sys.stderr)
    try:
        phishing, phish_info = build_phishing(prev, a.out)
    except Exception as e:
        print(f"STALE: phishing build failed, keeping yesterday's: {e}", file=sys.stderr)
        phishing = prev.get("phishing") or {}
        phish_info = {"state": prev.get("phishingState") or {}, "sources": {}}
        # carry yesterday's state file forward unchanged, so its SHA-256 still matches tomorrow
        sp = os.environ.get("PHISH_STATE", "")
        if sp and os.path.exists(sp):
            open(os.path.join(a.out, "phish-state.json"), "wb").write(open(sp, "rb").read())
    print("Popular domains (CrUX + Majestic, monthly)...", file=sys.stderr)
    try:
        popular_file, popular = build_popular(prev, a.out)
    except Exception as e:
        print(f"STALE: popular list failed, keeping last month's: {e}", file=sys.stderr)
        popular_file, popular = prev.get("popularFile") or {}, prev.get("popular") or {}
    # Scam links and numbers reported by Horus Shield users and confirmed by the Horus team in Horus Studio.
    community = {"domains": [], "phones": []}
    cpath = os.path.join(HERE, "community.json")
    if os.path.exists(cpath):
        try:
            c = json.load(open(cpath, encoding="utf-8"))
            community["domains"] = [{"d": str(x["d"]).lower()} for x in c.get("domains", []) if "." in str(x.get("d", "")) and x.get("src") != "watch"]
            community["phones"] = [{"p": str(x["p"])} for x in c.get("phones", []) if str(x.get("p", "")).isdigit()]
        except Exception as e:
            print(f"community.json ignored: {e}", file=sys.stderr)
    pack = {
        "schema": 1,
        "generatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": {
            "kev": "CISA Known Exploited Vulnerabilities (cisagov/kev-data)",
            "nvd": "NVD CVE records (fkie-cad/nvd-json-data-feeds)",
            "epss": "FIRST EPSS (api.first.org)",
            "eol": "endoflife.date",
            "windows": "Microsoft Windows release health",
            "drivers": "LOLDrivers (magicsword-io/LOLDrivers)",
            "stalkerware": "Echap stalkerware-indicators (CC-BY 4.0)",
            "c2": "ThreatFox (abuse.ch, CC0) + Echap C2 indicators",
            "oui": "IEEE OUI registry via silverwind/oui-data",
            "malware": "URLhaus + MalwareBazaar (abuse.ch, CC0)",
            "community": "Horus Shield user reports, confirmed by the Horus team",
            "mercenary": "MVT indicators (mvt-project/mvt-indicators, MIT; sets by Amnesty International, Citizen Lab, Google, Lookout and others)",
            "phishing": "phishunt.io (CC0 1.0) + Phishing.Database (Phishing-Database/Phishing.Database, MIT) while recent + destroylist (phishdestroy/destroylist, MIT)",
            "android": "OSV Android ecosystem (Android Security Bulletins, Google, CC BY 4.0)",
            "attestation": "Android key attestation revocation list (android.googleapis.com/attestation/status)",
            "popular": "Chrome UX Report top 1M origins (Google, CC BY 4.0, via zakird/crux-top-lists) + Majestic Million (majestic.com, CC BY 3.0)",
        },
        "stats": {
            "stalkerware": len(stalk), "mercenaryApps": len(merc_apps), "mercenarySets": merc_names,
            "c2Domains": len(c2["domains"]), "c2Ips": len(c2["ips"]),
            "malwareUrls": len(mal.get("urls", [])), "malwareSha256": len(mal.get("sha256", [])), "malwareApk": len(mal.get("apk", [])),
            "malwareCerts": len(mal.get("certs", [])), "malwareShort": (mal.get("short") or {}).get("n", 0),
            "phishingDomains": phishing.get("n", 0), "phishingSources": phish_info.get("sources", {}),
            "popularDomains": popular_file.get("n", 0), "popularInline": popular.get("n", 0),
            "drivers": len(drv), "androidKev": len(kev["android"]), "oui": len(oui), "eolProducts": len(eol["products"]),
            "vulnApps": len(vuln_apps), "vulnCount": sum(r["n"] for x in vuln_apps for r in x["ranges"]), "windowsUsed": len({x["cve"] for v in win["used"].values() for x in v}),
            "windowsBuilds": sum(len(v) for v in win["builds"].values()),
            "communityDomains": len(community["domains"]), "communityPhones": len(community["phones"]),
        },
        "phishing": phishing,
        "phishingState": phish_info.get("state", {}),
        "popular": popular,
        "popularFile": popular_file,
        "kev": kev, "vuln_apps": vuln_apps, "eol": eol, "windows": win, "drivers": drv, "stalkerware": stalk, "c2": c2, "oui": oui, "malware": mal, "community": community,
        "finance_eg": [{"brand": b, "rx": r} for b, r in FINANCE_EG],
        "android_spl_counts": spl_counts,
        "attest_revoked": revoked,
        "app_floors": app_floors() + chromium_floors(kev),
    }
    data = json.dumps(pack, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    open(os.path.join(a.out, "horus-intel.json"), "wb").write(data)
    pem = os.environ.get("HORUS_INTEL_KEY", "").encode() or open(a.key, "rb").read()
    open(os.path.join(a.out, "horus-intel.sig"), "w").write(sign(data, pem))
    # The phone's part of the pack, in the same shape as Intel.toSubset() in horus-mobile, gzipped and signed on its
    # own: about a third of the full pack. Phones check this signature over the .gz bytes before decompressing anything.
    phone = {
        "generatedAt": pack["generatedAt"],
        "stalkerware": [{"name": x.get("name", ""), "type": x.get("type", ""), "packages": x.get("packages", []),
                         "certificates": x.get("certificates", [])} for x in stalk],
        "c2": c2,
        "finance_eg": pack["finance_eg"],
        "android_kev": kev.get("android", []),
        "android_spl_counts": spl_counts,
        "attest_revoked": revoked,
        "app_floors": pack["app_floors"],
        "malware_urls": mal.get("urls", []),
        "malware_sha256": phone_hashes(mal),
        "malware_certs": mal.get("certs", []),
        "phishing": phishing,
        "popular": popular,
        "popularFile": popular_file,
        "community": community,
    }
    pz = gzip.compress(json.dumps(phone, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), 9, mtime=0)
    open(os.path.join(a.out, "horus-intel-phone.json.gz"), "wb").write(pz)
    open(os.path.join(a.out, "horus-intel-phone.sig"), "w").write(sign(pz, pem))
    print(f"  phone pack: {len(pz) // 1024} KB gzipped", file=sys.stderr)
    print(f"OK: {len(data)//1024} KB, KEV apps {len(kev['apps'])}, EOL {len(eol['products'])}, "
          f"builds {sum(len(v) for v in win['builds'].values())}, drivers {len(drv)}, android KEV {len(kev['android'])}, stalkerware {len(stalk)} (mercenary {len(merc_apps)}), c2 {len(c2['domains'])}d/{len(c2['ips'])}ip, "
          f"phishing {phishing.get('n', 0)}, oui {len(oui)}", file=sys.stderr)


if __name__ == "__main__":
    main()
