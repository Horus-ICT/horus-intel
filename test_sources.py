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
print(f"\nall {n} checks passed")
