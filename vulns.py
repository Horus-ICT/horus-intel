"""Flaws in the programs people have on Windows, from the NVD, in a form the Windows edition can compare without asking anyone.

Two lists:
  apps      for each program in APPS, version ranges with serious flaws (CVSS 7 or more) that a newer version fixes
  windows   for each Windows build, the flaws used in real attacks (CISA KEV) and the update number (UBR) that fixes them

A range is kept only when it names the version that fixes it: "update" is then advice that works. Source: NVD records, whole
years, from fkie-cad/nvd-json-data-feeds. This product uses data from the NVD API but is not endorsed or certified by the NVD.
"""
import datetime as dt, json, lzma, re, sys

FEED = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{}.json.xz"
YEARS, MIN_CVSS = 4, 7.0

# name, regex on the installed name (JavaScript-style, any case), NVD vendor:product, options:
#   ed     only this sw_edition ("esr"), or "-esr" for everything but it
#   upto   the maker's records say "up to and including" instead of naming the fixed version
#   esr    its long-support versions share the ordinary name: such a version counts only when the record names its own fix
APPS = [
    ("Google Chrome", r"^Google Chrome$", ["google:chrome"], {}),
    ("Microsoft Edge", r"^Microsoft Edge$", ["microsoft:edge_chromium"], {}),
    ("Mozilla Firefox", r"^Mozilla Firefox(?!.*\bESR\b)", ["mozilla:firefox"], {"ed": "-esr"}),
    ("Mozilla Firefox ESR", r"^Mozilla Firefox.*\bESR\b", ["mozilla:firefox", "mozilla:firefox_esr"], {"ed": "esr"}),
    ("Mozilla Thunderbird", r"^Mozilla Thunderbird", ["mozilla:thunderbird"], {"esr": True}),
    ("Adobe Acrobat / Reader", r"^Adobe Acrobat (Reader|DC|Reader DC|\(64-bit\))(?!.*\b20[12]\d\b)", ["adobe:acrobat_reader_dc", "adobe:acrobat_dc"], {}),
    ("Foxit PDF Reader", r"^Foxit (PDF )?Reader", ["foxit:pdf_reader"], {"upto": True}),
    ("Foxit PDF Editor", r"^Foxit PDF Editor", ["foxit:pdf_editor"], {"upto": True}),
    ("SumatraPDF", r"^SumatraPDF", ["sumatrapdfreader:sumatrapdf"], {}),
    ("WPS Office", r"^WPS Office", ["kingsoft:wps_office"], {}),
    ("LibreOffice", r"^LibreOffice(?!.*Help)", ["libreoffice:libreoffice"], {}),
    ("WinRAR", r"^WinRAR", ["rarlab:winrar"], {}),
    ("7-Zip", r"^7-Zip", ["7-zip:7-zip"], {}),
    ("VLC", r"^VLC media player", ["videolan:vlc_media_player"], {}),
    ("iTunes", r"^iTunes$", ["apple:itunes"], {}),
    ("IrfanView", r"^IrfanView", ["irfanview:irfanview"], {}),
    ("XnView MP", r"^XnView ?MP", ["xnview:xnviewmp", "xnsoft:xnview_mp"], {}),
    ("GIMP", r"^GIMP", ["gimp:gimp"], {}),
    ("Inkscape", r"^Inkscape", ["inkscape:inkscape"], {}),
    ("Blender", r"^Blender", ["blender:blender"], {}),
    ("Audacity", r"^Audacity", ["audacityteam:audacity", "audacity:audacity"], {}),
    ("Adobe Photoshop", r"^Adobe Photoshop (?!Elements)", ["adobe:photoshop"], {}),
    ("Adobe Illustrator", r"^Adobe Illustrator", ["adobe:illustrator"], {}),
    ("Adobe InDesign", r"^Adobe InDesign", ["adobe:indesign"], {}),
    ("Adobe Premiere Pro", r"^Adobe Premiere Pro", ["adobe:premiere_pro"], {}),
    ("Adobe After Effects", r"^Adobe After Effects", ["adobe:after_effects"], {}),
    ("Adobe Media Encoder", r"^Adobe Media Encoder", ["adobe:media_encoder"], {}),
    ("Adobe Audition", r"^Adobe Audition", ["adobe:audition"], {}),
    ("TeamViewer", r"^TeamViewer", ["teamviewer:teamviewer", "teamviewer:remote"], {}),
    ("AnyDesk", r"^AnyDesk", ["anydesk:anydesk"], {}),
    ("RustDesk", r"^RustDesk", ["rustdesk:rustdesk"], {}),
    ("Notepad++", r"^Notepad\+\+", ["notepad-plus-plus:notepad\\+\\+"], {}),
    ("Visual Studio Code", r"^Microsoft Visual Studio Code", ["microsoft:visual_studio_code"], {}),
    ("Node.js", r"^Node\.js", ["nodejs:node.js"], {}),
    ("Docker Desktop", r"^Docker Desktop", ["docker:docker_desktop", "docker:desktop"], {}),
    ("Oracle VirtualBox", r"^Oracle (VM )?VirtualBox", ["oracle:vm_virtualbox"], {}),
    ("VMware Workstation", r"^VMware Workstation", ["vmware:workstation", "vmware:workstation_pro", "broadcom:vmware_workstation"], {}),
    ("Wireshark", r"^Wireshark", ["wireshark:wireshark"], {}),
    ("PuTTY", r"^PuTTY", ["putty:putty"], {}),
    ("WinSCP", r"^WinSCP", ["winscp:winscp"], {}),
    ("FileZilla", r"^FileZilla (Client )?\d", ["filezilla-project:filezilla_client"], {}),
    ("KeePass", r"^KeePass Password Safe 2", ["keepass:keepass"], {}),
    ("qBittorrent", r"^qBittorrent", ["qbittorrent:qbittorrent"], {}),
    ("FortiClient", r"^FortiClient", ["fortinet:forticlient"], {}),
    ("GlobalProtect", r"^GlobalProtect", ["paloaltonetworks:globalprotect"], {}),
    ("Cisco Secure Client", r"^Cisco (AnyConnect|Secure Client)", ["cisco:anyconnect_secure_mobility_client", "cisco:secure_client"], {}),
]
NOT_WINDOWS = {"android", "iphone_os", "ipados", "macos", "mac_os", "mac_os_x", "linux", "linux_kernel", "chrome_os", "debian_linux"}


def cpe(s):
    return re.split(r"(?<!\\):", s)


def nums(v):
    """The first dotted number, as compareVersion in the Windows edition reads it: "ad 9.0.4" is 9.0.4."""
    m = re.search(r"\d+(?:\.\d+)*", v or "")
    n = [int(x) for x in m[0].split(".")] if m else []
    while n and n[-1] == 0:
        n.pop()
    return tuple(n)


def score(r):
    m = r.get("metrics") or {}
    s = [x["cvssData"]["baseScore"] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30") for x in m.get(k) or []]
    return max(s) if s else 0


def other_system(conf):
    """True when the record says the flaw needs a system that is not Windows."""
    for n in conf.get("nodes") or []:
        os_ = [cpe(m["criteria"]) for m in n.get("cpeMatch") or []]
        if os_ and all(p[2] == "o" for p in os_) and all(p[4] in NOT_WINDOWS or p[3] in ("apple", "linux", "google") for p in os_):
            return True
    return False


def split_esr(rs, majors):
    """Cuts the long-support versions out of the ordinary ranges. Thunderbird 153.9 has the fixes of 162.0 but a smaller number."""
    out = []
    for s, e, u in rs:
        lo, hi = (nums(s) or (0,))[0], nums(e)[0]
        for m in sorted(m for m in majors if lo <= m < hi):
            if nums(s) < (m,):
                out.append((s, str(m), False))
            s = str(m + 1)
        if nums(s) < nums(e):
            out.append((s, e, u))
    return out


def ranges(rec, products, opt, esr=()):
    """[(start, end, end is included)] of one record for one program."""
    out = []
    for conf in rec.get("configurations") or []:
        if other_system(conf):
            continue
        for n in conf.get("nodes") or []:
            for m in n.get("cpeMatch") or []:
                p = cpe(m["criteria"])
                if not m.get("vulnerable") or p[2] != "a" or f"{p[3]}:{p[4]}" not in products or p[10] in NOT_WINDOWS:
                    continue
                long = p[9] == "esr" or p[4].endswith("_esr")
                if (opt.get("ed") == "esr" and not long) or (opt.get("ed") == "-esr" and long):
                    continue
                if p[9] in ("webclient",):
                    continue
                start = m.get("versionStartIncluding") or m.get("versionStartExcluding") or ""
                end, upto = m.get("versionEndExcluding") or "", False
                if not end and opt.get("upto"):
                    end, upto = m.get("versionEndIncluding") or "", True
                if nums(end) and nums(start) < nums(end):
                    out.append((start, end, upto))
    if opt.get("esr"):
        out = split_esr(out, esr)
    return sorted(set(out))


def app_list(records):
    want = {p for a in APPS for p in a[2]}
    by = {}   # product -> records that name it, so each record is read once
    for r in records:
        sc = score(r)
        if sc < MIN_CVSS or r.get("vulnStatus") == "Rejected":
            continue
        for p in {":".join(cpe(m["criteria"])[3:5]) for c in r.get("configurations") or [] for n in c.get("nodes") or [] for m in n.get("cpeMatch") or []} & want:
            by.setdefault(p, {})[r["id"]] = (sc, r)
    # Mozilla's long-support versions, from its own records
    esr = {nums(e)[0] for _, r in by.get("mozilla:firefox", {}).values() for _, e, _ in ranges(r, ["mozilla:firefox"], {"ed": "esr"})}
    out = []
    for name, rx, products, opt in APPS:
        got = {}
        for sc, r in {k: v for p in products for k, v in by.get(p, {}).items()}.values():
            for k in ranges(r, products, opt, esr):
                g = got.setdefault(k, {"n": 0, "top": (0, "")})
                g["n"] += 1
                g["top"] = max(g["top"], (sc, r["id"]))
                if r.get("cisaExploitAdd"):
                    g.setdefault("used", []).append(r["id"])
        rs = []
        for (s, e, upto), g in sorted(got.items(), key=lambda kv: nums(kv[0][1]), reverse=True):
            x = {"endInc" if upto else "end": e, "n": g["n"], "cve": g["top"][1], "cvss": g["top"][0]}
            if s:
                x["start"] = s
            if g.get("used"):
                x["used"] = sorted(g["used"])
            rs.append(x)
        if rs:
            out.append({"name": name, "match": rx, "ranges": rs})
        print(f"  flaws {name}: {sum(x['n'] for x in rs)} in {len(rs)} ranges", file=sys.stderr)
    return out


def windows_used(records):
    """{build: [{cve, ubr}]}: flaws used in attacks, and the first update of that build without them."""
    out = {}
    for r in records:
        if not r.get("cisaExploitAdd"):
            continue
        for conf in r.get("configurations") or []:
            for n in conf.get("nodes") or []:
                for m in n.get("cpeMatch") or []:
                    p = cpe(m["criteria"])
                    g = re.fullmatch(r"10\.0\.(\d{5})\.(\d+)", m.get("versionEndExcluding") or "")
                    if g and m.get("vulnerable") and p[3] == "microsoft" and re.match(r"windows_1[01]_", p[4]):
                        b = out.setdefault(g[1], {})
                        b[r["id"]] = min(int(g[2]), b.get(r["id"], 1 << 30))   # two editions, two numbers: the lower one never blames a patched PC
    return {b: [{"cve": c, "ubr": u} for c, u in sorted(v.items(), key=lambda x: (-x[1], x[0]))] for b, v in sorted(out.items())}


def in_range(version, r):
    """The Windows edition's test, for the checks here."""
    v = nums(version)
    if not v or (r.get("start") and v < nums(r["start"])):
        return False
    return v <= nums(r["endInc"]) if "endInc" in r else v < nums(r["end"])


def load(get, today=None):
    y = (today or dt.date.today()).year
    recs = []
    for i in range(y - YEARS + 1, y + 1):
        b = get(FEED.format(i), timeout=300)
        if not b:
            if i == y:   # the first days of January
                continue
            raise RuntimeError(f"NVD {i} is missing")
        d = json.loads(lzma.decompress(b))["cve_items"]
        recs += [{k: r.get(k) for k in ("id", "vulnStatus", "metrics", "configurations", "cisaExploitAdd")} for r in d if r.get("configurations")]
        print(f"  NVD {i}: {len(d)} records", file=sys.stderr)
    return recs


def build(get):
    recs = load(get)
    return app_list(recs), windows_used(recs)
