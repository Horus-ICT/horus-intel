"""Offline checks for sign_control.py. Run: python test_control.py  (a throwaway key is made here)."""
import base64, json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.exceptions import InvalidSignature
import sign_control as sc

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
pub = key.public_key()
n = 0
def ok(name):
    global n; n += 1; print(f"ok {n} - {name}")

# 1. a good file signs, and the signature covers the domain prefix + exact bytes
data = sc.build({"off": ["ask", "link"], "minVersion": 170, "rollout": {"above": 175, "percent": 10}, "note": "x"}, 0, 1_800_000_000)
sig = base64.b64decode(sc.sign(data, pem))
pub.verify(sig, b"horus-control-v1\n" + data, padding.PKCS1v15(), hashes.SHA256())
o = json.loads(data)
assert o["off"] == ["ask", "link"] and o["minVersion"] == 170 and o["rollout"] == {"above": 175, "percent": 10} and o["seq"] == 1_800_000_000
ok("a valid control file is signed over the prefix and its exact bytes")

# 2. domain separation: the control signature does not verify the bare bytes (as a threat pack would be checked)
try:
    pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256()); raise SystemExit("control signature verified as a pack")
except InvalidSignature:
    pass
ok("a control signature never verifies as a threat-pack signature")

# 3. seq always grows, even if the clock is behind
assert json.loads(sc.build({}, 1_900_000_000, 1_800_000_000))["seq"] == 1_900_000_001
ok("seq is always newer than the last published one")

# 4. bad input is refused, never signed
for bad in [{"off": ["scan"]}, {"off": "link"}, {"minVersion": -1}, {"minVersion": True}, {"minVersion": "170"},
            {"rollout": {"above": 1}}, {"rollout": {"above": 1, "percent": 101}}, {"rollout": {"above": 1, "percent": 5, "x": 1}},
            {"note": "x" * 501}, {"debug": True}, []]:
    try:
        sc.build(bad, 0, 0); raise SystemExit(f"accepted {bad}")
    except ValueError:
        pass
ok("unknown features, bad numbers and unknown fields are refused")

# 5. 100% rollout is the same as none
assert json.loads(sc.build({"rollout": {"above": 5, "percent": 100}}, 0, 0))["rollout"] is None
ok("a 100% rollout is stored as no rollout")

# 6. the source file in the repo is valid
sc.check(json.load(open("control.json", encoding="utf-8")))
ok("control.json in the repo is valid")
print(f"\nall {n} checks passed")
