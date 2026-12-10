"""Sign the Horus Shield control file (what Horus Studio's owner can change on phones without a new version).

control.json (edited from Horus Studio, owner only) says:
  off         features switched off on phones, by key (only keys from FEATURES below)
  minVersion  phones older than this versionCode are asked to update (never blocked)
  rollout     {"above": N, "percent": P}: an update newer than versionCode N is offered to P% of phones
  note        free text for people, not used by phones

Output: out/control.json (the exact bytes phones read) and out/control.sig, an RSA-SHA256 (PKCS#1 v1.5) signature
with the intel key over  b"horus-control-v1\\n" + those bytes. The prefix keeps the two kinds apart: a control
signature never verifies as a threat pack, and a pack signature never verifies as a control file.
"seq" is set here (seconds since 1970) and must grow: phones ignore any control file not newer than the last one.

Run: python sign_control.py --out out [--prev prev-control.json]   (key from env HORUS_INTEL_KEY, PEM text)
"""
import argparse, base64, json, os, sys, time
from datetime import datetime, timezone

DOMAIN = b"horus-control-v1\n"
# the keys of app/src/main/assets/studio/features.json in horus-mobile
FEATURES = {"link", "bank", "whatsapp", "report", "repair", "trackers", "help", "ask", "root"}
ALLOWED = {"off", "minVersion", "rollout", "note"}


def check(src: dict) -> dict:
    """Returns the phone-facing fields, or raises ValueError with a reason a person can act on."""
    if not isinstance(src, dict):
        raise ValueError("control.json must be an object")
    extra = set(src) - ALLOWED - {"seq", "issued"}
    if extra:
        raise ValueError(f"unknown fields: {sorted(extra)}")
    off = src.get("off", [])
    if not isinstance(off, list) or not all(isinstance(x, str) for x in off):
        raise ValueError("off must be a list of feature keys")
    unknown = sorted(set(off) - FEATURES)
    if unknown:
        raise ValueError(f"unknown features in off: {unknown}")
    mv = src.get("minVersion", 0)
    if not isinstance(mv, int) or isinstance(mv, bool) or not 0 <= mv < 10_000_000:
        raise ValueError("minVersion must be a whole number")
    ro = src.get("rollout")
    if ro is not None:
        if not isinstance(ro, dict) or set(ro) != {"above", "percent"}:
            raise ValueError('rollout must be {"above": versionCode, "percent": 0-100} or null')
        a, p = ro["above"], ro["percent"]
        if not all(isinstance(x, int) and not isinstance(x, bool) for x in (a, p)) or not (0 <= a < 10_000_000 and 0 <= p <= 100):
            raise ValueError("rollout.above must be a versionCode and rollout.percent 0-100")
        if p == 100:
            ro = None  # everyone: same as no rollout
    note = src.get("note", "")
    if not isinstance(note, str) or len(note) > 500:
        raise ValueError("note must be text, at most 500 characters")
    return {"off": sorted(set(off)), "minVersion": mv, "rollout": ro, "note": note}


def build(src: dict, prev_seq: int, now: float) -> bytes:
    body = check(src)
    seq = max(int(now), prev_seq + 1)
    out = {"seq": seq, "issued": datetime.fromtimestamp(seq, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **body}
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sign(data: bytes, pem: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    key = serialization.load_pem_private_key(pem, password=None)
    return base64.b64encode(key.sign(DOMAIN + data, padding.PKCS1v15(), hashes.SHA256()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="control.json")
    ap.add_argument("--out", default="out")
    ap.add_argument("--prev", default="", help="the control.json phones have now, so seq keeps growing")
    a = ap.parse_args()
    pem = os.environ.get("HORUS_INTEL_KEY", "").encode()
    if not pem:
        sys.exit("HORUS_INTEL_KEY is not set")
    prev_seq = 0
    if a.prev and os.path.exists(a.prev):
        try:
            prev_seq = int(json.load(open(a.prev, encoding="utf-8")).get("seq", 0))
        except Exception:
            prev_seq = 0
    try:
        data = build(json.load(open(a.src, encoding="utf-8")), prev_seq, time.time())
    except ValueError as e:
        print(f"::error::control.json was not signed: {e}")
        sys.exit(1)
    os.makedirs(a.out, exist_ok=True)
    open(os.path.join(a.out, "control.json"), "wb").write(data)
    open(os.path.join(a.out, "control.sig"), "wb").write(sign(data, pem))
    print(data.decode("utf-8"))


if __name__ == "__main__":
    main()
