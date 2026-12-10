"""Offline checks for android_exposure.py on records in Google's OSV format. Run: python test_android_exposure.py"""
import io, json, zipfile
import android_exposure as ax

def z(records):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as f:
        for r in records:
            f.writestr(r["id"] + ".json", json.dumps(r))
    return b.getvalue()

def rec(i, cve, spl, pkg=":linux_kernel:", via_events=True):
    a = {"package": {"name": pkg, "ecosystem": "Android"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": ":0"}] + ([{"fixed": ":" + spl}] if via_events else [])}]}
    if not via_events:
        a["ecosystem_specific"] = {"spl": spl}
    return {"id": i, "aliases": ["A-" + i, cve], "affected": [a]}

n = 0
def ok(m):
    global n; n += 1; print(f"ok {n} - {m}")

# the real record shape (ASB-A-378455392, Feb 2025 bulletin)
by, counts = ax.build_spl(z([
    rec("ASB-A-378455392", "CVE-2024-53104", "2025-02-05"),
    rec("ASB-A-2", "CVE-2025-0002", "2025-03-01", via_events=False),
    rec("PUB-A-3", "CVE-2025-0003", "2025-04-01", pkg=":Pixel:"),
    rec("ASB-A-4", "CVE-2025-0004", "2025-06-01", pkg=":Pixel:"), rec("ASB-A-5", "CVE-2025-0004", "2025-05-05"),
]))
assert by["CVE-2024-53104"] == {"spl": "2025-02-05", "pixel": False}
assert by["CVE-2025-0002"]["spl"] == "2025-03-01"
ok("patch level read from the fixed event and from ecosystem_specific.spl")
assert by["CVE-2025-0003"] == {"spl": "2025-04-01", "pixel": True}
assert by["CVE-2025-0004"] == {"spl": "2025-05-05", "pixel": False}
ok("a Pixel-only fix is marked, and a general fix wins over it")
assert counts == {"2025-02-05": 1, "2025-03-01": 1, "2025-05-05": 1}
ok("fix counts per patch level leave out Pixel-only fixes")

kev = [{"cve": "CVE-2024-53104"}, {"cve": "CVE-2025-0003"}, {"cve": "CVE-2099-0001"}]
assert ax.attach(kev, by) == 2
assert kev[0]["spl"] == "2025-02-05" and "splPixel" not in kev[0] and kev[1]["splPixel"] is True and "spl" not in kev[2]
ok("exploited flaws get their patch level; unknown ones are left for the date rule")

st = {"entries": {"00c3a1": {"status": "REVOKED"}, "2c8cdddfd5e03bfc": {"status": "REVOKED", "expires": "2020-11-13"},
                  "abc": {"status": "SUSPENDED", "expires": "2099-01-01"}, "def": {"status": "VALID"}, "x!": {"status": "REVOKED"}}}
assert ax.revoked_serials(st, today="2026-12-10") == ["abc", "c3a1"]
ok("revocations: revoked and suspended kept, expired and malformed dropped, leading zeros removed like BigInteger.toString(16)")
print(f"\nall {n} checks passed")
