"""Offline checks: a source that moves, breaks or shrinks must never empty the pack in silence. Run: python test_sources.py"""
import contextlib, gzip, io, json, os, tempfile
import build_intel as b, brand_watch as w, check_pack as c

n = 0
def ok(name):
    global n; n += 1; print(f"ok {n} - {name}")

def lst(tag, k): return "\n".join(f"{tag}{i}.example-{tag}.com" for i in range(k)).encode()
M = f"{b.GH}/{b.PHISHDB}/master/phishing-domains-ACTIVE/"
D = f"{b.GH}/{b.DESTROY}/main/dns/active_domains.txt"
good = {"https://phishunt.io/blocklist/domains.txt": lst("h", 500),
        M + "phishing-domains-ACTIVE.manifest.txt": b"phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE2.txt\n",
        M + "phishing-domains-ACTIVE1.txt": lst("a", 90_000), M + "phishing-domains-ACTIVE2.txt": lst("b", 30_000),
        D: lst("d", 40_000) + b"\ntelegram.im\npages.dev\nwww.known.com\nscam.pages.dev\nmoi.gov.eg\n",
        f"{b.GH}/zakird/crux-top-lists/main/data/global/current.csv.gz":
            gzip.compress(("origin,rank\nhttps://telegram.im,1000\nhttps://www.known.com,5000\n" + "\n".join(f"https://s{i}.com,1000000" for i in range(500_100))).encode())}

def run(files, prev=None, **env):
    """(result or exception, what the build log says)"""
    b.get = lambda url, **k: files.get(url)
    b._last_commit_age = lambda *a: 1
    log = io.StringIO(); old = dict(os.environ); os.environ.update(env)
    try:
        with contextlib.redirect_stderr(log), tempfile.TemporaryDirectory() as t:
            try: r = b.build_phishing(prev or {}, t)
            except Exception as e: r = e
    finally: os.environ.clear(); os.environ.update(old)
    return r, log.getvalue()

(f, info), log = run(good)
assert f["n"] > 160_000 and "STALE" not in log, log
assert b.bloom_has(f, "a7.example-a.com") and b.bloom_has(f, "b7.example-b.com") and b.bloom_has(f, "d7.example-d.com")
ok("all parts of the split list and the second list are read")
assert b.bloom_has(f, "scam.pages.dev") and not any(b.bloom_has(f, d) for d in ("telegram.im", "pages.dev", "www.known.com", "moi.gov.eg"))
ok("popular sites, hosting platforms and gov.eg never come in from the second list")

b.community_file = lambda: {"domains": [{"d": "cibeg-login.example", "src": "watch"}, {"d": "reported.example"}]}
(f, _), log = run(good); assert b.bloom_has(f, "cibeg-login.example") and not b.bloom_has(f, "reported.example")
b.community_file = lambda: {}
ok("a look-alike confirmed in Studio joins the phishing list")

moved = {k: v for k, v in good.items() if "ACTIVE" not in k}
r, log = run(moved, {"phishing": {"n": 394_010}})
assert isinstance(r, Exception) and "fell from 394010" in str(r) and "STALE: Phishing.Database failed" in log
ok("2026-12-22 again: the main list moves -> yesterday's filter is kept and the log says STALE")
r, log = run(moved, {"phishing": {"n": 394_010}}, ACCEPT_DROP="1"); assert r[0]["n"] > 40_000
ok("the owner can accept a smaller list on purpose")
r, log = run({k: v for k, v in good.items() if k != D}, {"phishing": {"n": 160_000}}); assert r[0]["n"] > 120_000 and "STALE: destroylist failed" in log
ok("the second list failing alone is reported and does not stop the build")
for name, v in (("a page instead of a list", b"<html><body>Not here</body></html>"), ("an odd file name", b"../../x.txt\n"), ("empty", b"")):
    r, log = run({**good, M + "phishing-domains-ACTIVE.manifest.txt": v}, {"phishing": {"n": 394_010}}); assert isinstance(r, Exception) and "STALE" in log, name
r, log = run({**good, M + "phishing-domains-ACTIVE1.txt": lst("a", 10), M + "phishing-domains-ACTIVE2.txt": lst("b", 10)}, {"phishing": {"n": 394_010}}); assert isinstance(r, Exception)
ok("a broken manifest, an error page or a nearly empty list counts as a failure")

now = {"stalkerware": 138, "c2Domains": 8268, "malwareUrls": 20000, "malwareSha256": 30000, "phishingDomains": 517_000, "popularDomains": 1_564_003,
       "drivers": 2237, "androidKev": 53, "oui": 40767, "eolProducts": 10, "windowsBuilds": 794}
assert c.problems(now, now) == [] and c.problems(now, {}) == []
for k in c.FLOOR: assert c.problems({**now, k: 0}, now), k
assert c.problems({**now, "phishingDomains": 1348}, {**now, "phishingDomains": 1337}), "the floor must hold even when yesterday was already broken"
assert c.problems({**now, "phishingDomains": 200_000}, now) and not c.problems({**now, "phishingDomains": 200_000}, now, True)
assert not c.problems({**now, "c2Domains": 3000}, now)
ok("the gate stops a pack when any source is empty, tiny or halved")

bs = w.brands(); hit = lambda d: (w.match(d, bs) or [None])[0]
for d, br in {"cibeg.online": "CIB", "bank-alahly.com": "National Bank of Egypt", "vodafonegypt.com": "Vodafone Cash", "etisalat-support.click": "e& Cash", "instapay-egypt.net": "InstaPay",
              "banquemlsr.com": "Banque Misr", "xn--" + "\u0430lexbank".encode("punycode").decode() + ".com": "AlexBank", "fawry-pay.shop": "Fawry", "egyptpost-track.top": "Egypt Post", "mobile-cibapp.com": "CIB", "digital-egypt-gov.com": "Government services"}.items():
    assert hit(d) == br, (d, hit(d))
ok("addresses that borrow an Egyptian brand are found, also with look-alike letters")
for d in ("cibeg.com", "www.cibeg.com", "ebank.nbe.com.eg", "digital.gov.eg", "banquemisr.com", "vodafone.com.eg", "orange.com", "thestrategypost.com", "ignitedata.com.au", "elypost.com", "takween-acad.com",
          "equatedata.xyz", "bbconline.co.id", "hdconline.com.au", "nbeads.com", "cibc.com", "value-shop.com", "cairo-post.com", "youm7.com", "google.com"):
    assert hit(d) is None, (d, hit(d))
ok("the real sites and unrelated names are not")
# ---- Android malware fingerprints: what a phone is given
H = lambda c, i: (c + f"{i:063x}").upper()
reply = lambda k: json.dumps({"query_status": "ok", "data": [{"sha256_hash": H("a", i), "file_type": "apk"} for i in range(k)] + [{"sha256_hash": H("e", 1), "file_type": "exe"}]})
def apk(text, old=(), full=None, extra=None):
    log = io.StringIO()
    with contextlib.redirect_stderr(log): return b.apk_hashes(lambda *a, **k: text, "KEY", extra, list(old), full), log.getvalue()
got, _ = apk(reply(1000), extra=[H("c", 9)]); assert len(got) == 1001 and H("e", 1) not in got and got[0] == H("c", 9)
ok("only APK fingerprints enter the Android list")
old = [H("b", i) for i in range(29_900)]
got, _ = apk(reply(1000), old); assert len(got) == 30_000 and got[:1000] == [H("a", i) for i in range(1000)] and got[1000] == old[0]
ok("new ones go first and the oldest fall off at the cap")
got, log = apk(None, old); assert got == old and "STALE" in log
ok("a day without the source keeps yesterday's list and says STALE")
asked = []
def fam(url, data=None): asked.append(data.decode()); return json.dumps({"query_status": "ok", "data": [{"sha256_hash": H("d", len(asked)), "file_type": "apk", "first_seen": f"2026-{len(asked) % 12 + 1:02d}-01"}]})
with contextlib.redirect_stderr(io.StringIO()): got = b.apk_hashes(fam, "KEY", [], [])
assert len(asked) == len(got) == 1 + len(b.APK_FAMILIES) + len(b.APK_TAGS)
asked.clear()
with contextlib.redirect_stderr(io.StringIO()): b.apk_hashes(fam, "KEY", [], old)
assert len(asked) == 1; ok("a short list is started from the known families; a long one asks once a day")
def broken(): raise OSError("https://x/KEY/full")
got, log = apk(reply(10), full=broken); assert len(got) == 10 and "KEY" not in log
ok("a failed full index never prints the key")
rows = ['# comment', f'"2026-01-01 00:00:00", "{"1"*64}", "{"1"*32}", "{"1"*40}", "x", "a.apk", "apk", "application/zip", "Hydra"',
        f'"2026-05-01 00:00:00", "{"2"*64}", "{"2"*32}", "{"2"*40}", "x", "b.exe", "exe", "application/x-dosexec", "n/a"',
        f'"2026-06-01 00:00:00", "{"3"*64}", "{"3"*32}", "{"3"*40}", "x", "c", "apk", "application/zip", "n/a"']
assert b.apk_rows(rows) == ["3" * 64, "1" * 64]; ok("the full index gives APKs only, newest first")
assert b.phone_hashes({"apk": old[:499], "sha256": ["X"]}) == ["X"] and b.phone_hashes({"apk": old[:500], "sha256": ["X"]}) == old[:500]
ok("a phone keeps the mixed list until the Android one is big enough")

# ---- the keys malware is signed with
def smp(i, fam, serial="4c1a9b77", who="Dev", typ="apk", a="2024-03-01T10:11:12Z", seen="2024-05-01 00:00:00", **k):
    return {"first_seen": seen, "sha256_hash": H("f", i), "file_type": typ, "signature": fam, "code_sign": [{"subject_cn": who, "issuer_cn": who, "serial_number": serial, "valid_from": a, "valid_to": "2051-07-18T10:11:12Z", **k}]}
def certs(rows, old=()):
    with contextlib.redirect_stderr(io.StringIO()): return b.apk_certs(rows, list(old))
K = "4c1a9b77|20240301101112|20510718101112"
assert certs([smp(1, "Hydra"), smp(2, "Hydra")]) == [{"k": K, "f": "Hydra", "n": 2}]; ok("a key that signed two files of one family is listed")
assert certs([smp(1, "Hydra", "004C1A9B77", a="2024-03-01 10:11:12"), smp(2, "Hydra")])[0]["k"] == K; ok("zeros, capitals and date styles do not matter")
assert not certs([smp(1, "Hydra"), smp(1, "Hydra")]) and not certs([smp(1, "Hydra")]); ok("one file, also when it comes twice, is not enough")
assert not certs([smp(1, None), smp(2, None)]) and not certs([smp(1, "SomeName"), smp(2, "SomeName")]) and not certs([smp(1, "Hydra", typ="exe"), smp(2, "Hydra", typ="exe")])
ok("files without a known Android family do not count")
for bad in ("936eacbe07f201df", "b3998086d056cffa", "f2a73396bd38767a", "0BDE2ADF8F2115A3E6DA3A30DD1F386633457371"): assert not certs([smp(i, "SpyNote", bad) for i in range(9)]), bad
assert not certs([smp(i, "SpyNote", "01", "Android Debug") for i in range(9)]); ok("Android's public keys and debug keys are never listed: honest apps use them too")
mixed = [smp(i, f) for i, f in enumerate(["Hydra", "Hydra", "SpyNote", "Anubis"])]
assert not certs(mixed) and not certs(mixed, [{"k": K, "f": "Hydra", "n": 2}]); ok("a key passed around between families is left out, also when yesterday listed it")
assert certs([smp(i, f) for i, f in enumerate(["Cerberus", "Ermac", "Hook", "Alien"] * 2)]); ok("names for one line of malware are one family")
assert not certs([smp(1, "Hydra"), smp(2, "Hydra"), smp(3, "Triada")]); ok("a key seen with malware that hides in honest companies' apps is left out")
assert not certs([smp(i, "IRATA", "58118218", "Anywhere Software", a="2016-08-24T08:23:07Z", seen="2016-09-01") for i in range(9)])
assert not certs([], [{"k": "58118218|20160824082307|20541223082307", "f": "IRATA", "n": 115}, {"k": "231bc320|20160110080309|21151217080309", "f": "IRATA", "n": 138}])
ok("the ready-made key of the B4A app maker is left out, also when yesterday's list has it")
assert not certs([smp(1, "Hydra", seen="2026-06-01"), smp(2, "Hydra", seen="2026-07-01")], [{"k": K, "f": "Hydra", "n": 2}]) and certs([smp(1, "Hydra", seen="2026-02-01"), smp(2, "Hydra", seen="2026-07-01")])
ok("a key made more than two years before the first malware found with it came with a tool")
assert not certs([smp(1, "Hydra", seen=""), smp(2, "Hydra", seen="")]); ok("a file without a date proves nothing")
DPT = {"k": "1|20241105125239|20491030125239", "f": "IRATA", "n": 13}
assert not certs([], [DPT]) and not certs([smp(i, "IRATA", "01", "dpt", a="2024-11-05T12:52:39Z", seen="2025-01-01") for i in range(9)])
ok("the key inside the open-source packer dpt-shell is left out, also from yesterday's list")
for w_ in ("test", "Test", "debug", "key0", "", "my-test"): assert not certs([smp(i, "Hydra", who=w_) for i in range(9)], [{"k": K, "f": "Hydra", "n": 9}]), w_
assert certs([smp(i, "Hydra", who="Tester Soft") for i in range(2)]) and certs([smp(i, "Joker", who="Android") for i in range(2)])
ok("a key with a name that says nothing (test, debug, key0) is left out; a real name is not")
o = {"k": "a1|20200101000000|20400101000000", "f": "Hydra", "n": 5}
assert certs([], [o]) == [o]; ok("a day without the source keeps yesterday's keys")
# ---- flaws in Windows programs (vulns.py)
import vulns as v
def rec(i, *cpes, sc=8.8, used=False, nodes=None):
    m = [{"vulnerable": True, "criteria": c, **({"versionStartIncluding": s} if s else {}), **({k: e} if e else {})} for c, s, k, e in cpes]
    return {"id": f"CVE-2026-{i}", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": sc}}]}, "cisaExploitAdd": "2026-01-01" if used else None,
            "configurations": [{"operator": "AND", "nodes": [{"cpeMatch": m}] + (nodes or [])}]}
C = lambda p, ed="*", sys_="*", part="a": f"cpe:2.3:{part}:{p}:*:*:*:*:{ed}:{sys_}:*:*"
EX, IN = "versionEndExcluding", "versionEndIncluding"
def flagged(recs, name, version):
    with contextlib.redirect_stderr(io.StringIO()): L = v.app_list(recs)
    return sum(r["n"] for a in L if a["name"] == name for r in a["ranges"] if v.in_range(version, r))
R = [rec(1, (C("rarlab:winrar"), "", EX, "7.13"), used=True), rec(2, (C("rarlab:winrar"), "", EX, "7.12"), sc=5.0)]
assert flagged(R, "WinRAR", "7.12") == 1 and flagged(R, "WinRAR", "7.01.0") == 1 and flagged(R, "WinRAR", "7.13") == 0 and flagged(R, "WinRAR", "7.13.0") == 0
ok("a program is flagged below the fixed version only, and small flaws are left out")
assert flagged([rec(3, (C("anydesk:anydesk"), "", IN, "9.0.4"))], "AnyDesk", "9.0.4") == 0 and flagged([rec(3, (C("foxit:pdf_reader"), "", IN, "2026.2.0"))], "Foxit PDF Reader", "2026.2.0") == 1
ok("a flaw without a fixed version is not reported, except where the maker writes it as 'up to'")
only = {"cpeMatch": [{"vulnerable": False, "criteria": C("linux:linux_kernel", part="o")}]}
assert flagged([rec(4, (C("docker:desktop", sys_="macos"), "", EX, "4.62"))], "Docker Desktop", "4.1") == 0 and flagged([rec(5, (C("rarlab:winrar"), "", EX, "7.13"), nodes=[only])], "WinRAR", "7.1") == 0
ok("flaws of other systems are left out")
F = [rec(6, (C("mozilla:firefox"), "", EX, "162.0"), (C("mozilla:firefox", "esr"), "", EX, "140.17"), (C("mozilla:firefox", "esr"), "141.0", EX, "153.4")),
     rec(7, (C("mozilla:thunderbird"), "", EX, "162.0")), rec(8, (C("mozilla:thunderbird"), "", EX, "140.17"), (C("mozilla:thunderbird"), "141.0", EX, "153.4"), (C("mozilla:thunderbird"), "154.0", EX, "162.0"))]
assert flagged(F, "Mozilla Firefox ESR", "153.4") == 0 and flagged(F, "Mozilla Firefox ESR", "153.3") == 1 and flagged(F, "Mozilla Firefox", "161.0") == 1
assert flagged(F, "Mozilla Thunderbird", "153.9") == 0 and flagged(F, "Mozilla Thunderbird", "140.17.1") == 0 and flagged(F, "Mozilla Thunderbird", "153.3") == 1 and flagged(F, "Mozilla Thunderbird", "161") == 2 and flagged(F, "Mozilla Thunderbird", "162.0") == 0
ok("a patched long-support version is never called old")
import re
names = {n: r for n, r, *_ in b.KEV_APPS}
assert re.search(names["Mozilla Firefox ESR"], "Mozilla Firefox 128.14.0 ESR (x64 ar)") and not re.search(names["Mozilla Firefox"], "Mozilla Firefox 128.14.0 ESR (x64 ar)") and re.search(names["Mozilla Firefox"], "Mozilla Firefox (x64 ar)")
fx = rec(9, (C("mozilla:firefox"), "", EX, "131.0.2"), (C("mozilla:firefox", "esr"), "128.1", EX, "128.3.1"), (C("mozilla:firefox", sys_="android"), "", EX, "999"))
assert [r[EX] for r in b.cpe_ranges(fx, ["mozilla:firefox"], True)] == ["128.3.1"] and [r[EX] for r in b.cpe_ranges(fx, ["mozilla:firefox"], False)] == ["131.0.2"]
ok("the exploited-flaw list keeps Firefox and Firefox ESR apart, and phones out")
W = C("microsoft:windows_11_24h2", part="o")
u = v.windows_used([rec(10, (W, "", EX, "10.0.26100.4061"), used=True), rec(11, (W, "", EX, "10.0.26100.9999")), rec(12, (C("microsoft:windows_server_2025", part="o"), "", EX, "10.0.26100.5000"), used=True)])
assert u == {"26100": [{"cve": "CVE-2026-10", "ubr": 4061}]}; ok("Windows: only flaws used in attacks, with the update that fixes them")

# ---- the oldest safe version of phone apps
import datetime as dt
kv = {"apps": [{"name": "Google Chrome", "ranges": [{"versionEndExcluding": e, "dateAdded": d, "cve": c} for e, d, c in
      (("149.0.7827.103", "2026-06-10", "CVE-A"), ("157.0.8103.50", "2026-11-10", "CVE-B"), ("160.0.1.2", "2026-12-20", "CVE-C"))]}]}
fl = b.chromium_floors(kv, dt.date(2026, 12, 29))
assert {x["pkg"] for x in fl} == set(b.CHROMIUM_APPS) and all(x["minName"] == "157.0" and x["exploited"] and "CVE-B" in x["ref"] for x in fl)
ok("phone browsers take the newest flaw used in attacks, after phones had time to update")
assert b.chromium_floors({"apps": []}) == [] and b.chromium_floors(kv, dt.date(2020, 1, 1)) == []; ok("no list of flaws, no floor")
assert len(b.app_floors()) >= 4 and all(("min" in x) != ("minName" in x) for x in b.app_floors()); ok("app_floors.json reads well")

# ---- every malware fingerprint, in short form
import base64
def short(*a):
    with contextlib.redirect_stderr(io.StringIO()): return b.short_hashes(*a)
has = lambda s, h: bytes.fromhex(h[:16]) in [base64.b64decode(s["b64"])[i:i + 8] for i in range(0, s["n"] * 8, 8)]
import hashlib
X = [hashlib.sha256(str(i).encode()).hexdigest().upper() for i in range(6)]
one = short(X[:2], {}, [X[2], "not a hash"]); two = short([X[3], X[0].lower()], one, [])
assert one["n"] == 3 and two["n"] == 4 and all(has(two, h) for h in X[:4]) and not has(two, X[4]); ok("fingerprints pile up from day to day, without repeats")
cap, b.SHORT_CAP = b.SHORT_CAP, 3
three = short([X[4]], two, []); b.SHORT_CAP = cap
assert three["n"] == 3 and has(three, X[4]) and not has(three, X[2]); ok("at the cap the oldest fall off")

print(f"\nall {n} checks passed")
