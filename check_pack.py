#!/usr/bin/env python3
"""The last gate before a pack is published, and what Horus Studio's Health page reads (intel-status.json).

  python check_pack.py out/horus-intel.json prev-pack.json out-build.log intel-status.json

Every counter has a floor, and may not fall by half from yesterday's pack. A pack that fails is not published: phones keep
the last good one. ACCEPT_DROP=1 lets the owner publish a smaller list on purpose (floors still hold).
"""
import datetime as dt, gzip, json, os, sys

# About a third of what each source gave on 2026-12-23. Lower one only with a reason in the pull request.
FLOOR = {"stalkerware": 80, "c2Domains": 2500, "malwareUrls": 1000, "malwareSha256": 1000, "phishingDomains": 150_000, "popularDomains": 500_000,
         "drivers": 800, "androidKev": 25, "oui": 15_000, "eolProducts": 6, "windowsBuilds": 250}
MAX_DROP = 0.5
# feeds of the last days go up and down by themselves: only their floor counts
VOLATILE = {"c2Domains", "malwareUrls", "malwareSha256"}


def problems(stats, before, accept=False):
    out = []
    for k, floor in FLOOR.items():
        n, old = int(stats.get(k) or 0), int((before or {}).get(k) or 0)
        if n < floor:
            out.append(f"{k}: {n}, expected at least {floor}")
        elif not accept and k not in VOLATILE and n < old * (1 - MAX_DROP):
            out.append(f"{k}: fell from {old} to {n}")
    return out


def main(pack, prev, log, status):
    p = json.load(open(pack, encoding="utf-8"))
    try:
        before = json.load(open(prev, encoding="utf-8")).get("stats", {})
    except Exception:
        before = {}
    bad = problems(p.get("stats", {}), before, os.environ.get("ACCEPT_DROP") == "1")
    ph = json.loads(gzip.decompress(open(os.path.join(os.path.dirname(pack), "horus-intel-phone.json.gz"), "rb").read()))
    if ph.get("generatedAt") != p.get("generatedAt") or len(ph.get("stalkerware", [])) != len(p.get("stalkerware", [])) \
            or ph.get("phishing", {}).get("n") != p.get("phishing", {}).get("n"):
        bad.append("the phone pack does not match the full pack")
    ak = p.get("kev", {}).get("android", [])
    if sum(1 for k in ak if k.get("spl")) < 20:
        print("::warning::Few exploited Android flaws have a patch level; phones fall back to the date rule")
    stale = [l[6:].strip() for l in open(log, encoding="utf-8", errors="ignore") if l.startswith("STALE:")]
    keep = {k: v for k, v in p.get("stats", {}).items() if isinstance(v, int)}
    json.dump({"at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "ok": not bad, "problems": bad, "stale": stale, "stats": keep},
              open(status, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("stats:", json.dumps(keep))
    for b in bad:
        print(f"::error::Not publishing. {b}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:5]))
