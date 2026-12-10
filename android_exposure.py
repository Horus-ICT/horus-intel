"""Android exposure data for Horus Shield: which security patch level fixes which flaw, and Google's attestation
revocation list. Both go into the signed phone pack, so phones never contact Google for them.

  * OSV "Android" ecosystem (Google's Android, Pixel and partner bulletins as OSV records): each ASB-A record has the
    CVE among its aliases and the fixing security patch level (SPL) as the "fixed" event, e.g. ":2025-02-05".
  * android.googleapis.com/attestation/status: serial numbers of revoked or suspended attestation certificates.
"""
import datetime as dt, io, json, re, zipfile

OSV_ANDROID = "https://osv-vulnerabilities.storage.googleapis.com/Android/all.zip"
ATTEST_STATUS = "https://android.googleapis.com/attestation/status"
SPL = re.compile(r"^:?(\d{4}-\d{2}-\d{2})$")


def _spls(rec):
    """(spl, pixel_only) for each affected package of one OSV record."""
    out = []
    for a in rec.get("affected", []):
        name = (a.get("package") or {}).get("name", "").lower()
        pixel = "pixel" in name
        spl = (a.get("ecosystem_specific") or {}).get("spl")
        if not spl:
            for r in a.get("ranges", []):
                for e in r.get("events", []):
                    m = SPL.match(str(e.get("fixed", "")))
                    if m:
                        spl = m.group(1)
        if spl and SPL.match(spl):
            out.append((spl.lstrip(":"), pixel))
    return out


def build_spl(zip_bytes):
    """-> ({cve: {"spl": "YYYY-MM-DD", "pixel": bool}}, {spl: count of fixes for all Android phones})"""
    by_cve, counts = {}, {}
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
        for n in z.namelist():
            if not n.endswith(".json"):
                continue
            try:
                rec = json.loads(z.read(n))
            except Exception:
                continue
            spls = _spls(rec)
            if not spls:
                continue
            general = sorted(s for s, p in spls if not p)
            for s in set(general):
                counts[s] = counts.get(s, 0) + 1
            best = (general[0], False) if general else (sorted(s for s, _ in spls)[0], True)
            for cve in [x for x in rec.get("aliases", []) if x.startswith("CVE-")]:
                cur = by_cve.get(cve)
                # the general fix wins over a Pixel-only one; among equals, the earliest patch level
                if cur is None or (cur["pixel"] and not best[1]) or (cur["pixel"] == best[1] and best[0] < cur["spl"]):
                    by_cve[cve] = {"spl": best[0], "pixel": best[1]}
    return by_cve, dict(sorted(counts.items()))


def attach(android_kev, by_cve):
    """Adds "spl" (and "splPixel" when only Pixel phones got it in a bulletin) to each exploited Android flaw."""
    n = 0
    for k in android_kev:
        x = by_cve.get(k.get("cve"))
        if x:
            k["spl"] = x["spl"]
            if x["pixel"]:
                k["splPixel"] = True
            n += 1
    return n


def revoked_serials(status_json, today=None):
    """Serials (lowercase hex, no leading zeros) that are REVOKED or SUSPENDED and not past their "expires" date."""
    today = today or dt.date.today().isoformat()
    out = set()
    for serial, e in (status_json.get("entries") or {}).items():
        if not isinstance(e, dict) or e.get("status") not in ("REVOKED", "SUSPENDED"):
            continue
        if e.get("expires") and str(e["expires"]) < today:
            continue
        s = str(serial).lower().lstrip("0") or "0"
        if re.fullmatch(r"[0-9a-f]+", s):
            out.add(s)
    return sorted(out)
