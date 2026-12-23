#!/usr/bin/env python3
"""New web addresses that borrow the name of an Egyptian bank, wallet or public service.

Reads the domains registered in the last days (WhoisDS free list, via cenk/nrd) and the phishing lists the pack already
uses, and writes the names that resemble a brand in eg_brands.json to brand-watch.json. They are CANDIDATES that nobody has
reviewed: they never enter the pack by themselves. The owner looks at them in Horus Studio, and only an address he confirms
is added to community.json. Nothing about any user is read or sent.
"""
import json, os, re, sys, unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
SLD = {"com", "co", "net", "org", "gov", "edu", "ac", "info", "name"}
LURE = r"(?:pay|wallet|cash|bank|login|log-in|signin|verify|verif|secure|support|update|online|app|egypt|egy|eg|misr|gift|prize|win|offer|card|otp|account|help|service|track|post|delivery|customer|refund|loan|bonus)"
# look-alike letters: Cyrillic and Greek ones, and digits used as letters
GLYPH = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ο": "o", "ρ": "p", "α": "a", "ı": "i", "ł": "l",
                       "0": "o", "1": "l", "3": "e", "4": "a", "5": "s"})


def brands():
    return json.load(open(os.path.join(HERE, "eg_brands.json"), encoding="utf-8"))["brands"]


def label(domain):
    """The part of a domain its owner chose: cibeg-login.com -> cibeg-login, x.com.eg -> x."""
    p = domain.lower().strip(".").split(".")
    if len(p) > 2 and p[-2] in SLD:
        return p[-3]
    return p[-2] if len(p) > 1 else p[0]


def plain(s):
    """Readable letters only: punycode decoded, accents removed, look-alike letters replaced."""
    if s.startswith("xn--"):
        try:
            s = s[4:].encode("ascii").decode("punycode")
        except Exception:
            pass
    s = "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))
    return s.translate(GLYPH)


def near(a, b):
    """True when a and b differ by one letter (added, missing, changed, or two neighbours swapped)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    s, l = (a, b) if len(a) < len(b) else (b, a)
    return any(l[:i] + l[i + 1:] == s for i in range(len(l)))


def match(domain, bs):
    """(brand, why) when a domain resembles a brand, else None."""
    d = domain.lower().strip(".")
    raw = label(d)
    lab = plain(raw)
    joined = lab.replace("-", "")
    for b in bs:
        if any(d == o or d.endswith("." + o) for o in b["official"]):
            return None
    for b in bs:
        for n in b["names"]:                     # long, distinctive names: enough on their own
            if n in joined and not any(x in joined for x in b.get("not", [])):
                return b["brand"], "contains the name"
            if len(n) >= 9 and any(near(seg, n) for seg in {joined, *lab.split("-")}):
                return b["brand"], "one letter away"
        for n in b.get("short", []):             # short names need a second word that such pages use
            if re.search(rf"(?:^|-){n}(?:-?{LURE})(?:$|-|\d)|(?:^|-){LURE}-?{n}(?:$|-|\d)", lab):
                return b["brand"], "short name with a lure word"
    return None


def recent(text):
    """(domains, age in days) of the new-registrations file; its header says when it was made."""
    import datetime as dt
    m = re.search(r"Last update: (\d{1,2} \w{3} \d{4})", text[:1000])
    age = (dt.datetime.now(dt.timezone.utc).date() - dt.datetime.strptime(m[1], "%d %b %Y").date()).days if m else None
    return [l.strip().lower() for l in text.splitlines() if "." in l and not l.startswith("#")], age


def scan(domains, bs=None):
    bs = bs or brands()
    out = []
    for d in sorted(set(domains)):
        m = match(d, bs)
        if m:
            out.append({"d": d, "brand": m[0], "why": m[1]})
    return out


def main(out):
    import datetime as dt
    from build_intel import GH, must_get, phishdb_domains, destroylist_domains
    text = must_get(f"{GH}/cenk/nrd/main/nrd-last-10-days.txt", timeout=240).decode("utf-8", "ignore")
    new, age = recent(text)
    if len(new) < 100_000 or age is None or age > 4:
        raise RuntimeError(f"the list of new domains looks broken: {len(new)} domains, {age} days old")
    listed = phishdb_domains()[0] | destroylist_domains()
    done = set()
    try:                                         # already confirmed in Studio
        done = {str(x["d"]).lower() for x in json.load(open(os.path.join(HERE, "community.json"), encoding="utf-8")).get("domains", [])}
    except Exception:
        pass
    found = [x | {"listed": x["d"] in listed} for x in scan(new) if x["d"] not in done]
    json.dump({"at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "read": len(new),
               "note": "Names that resemble an Egyptian brand. Not reviewed: being here does not mean a site is a scam.",
               "candidates": found[:200]}, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"{len(new)} new domains read, {len(found)} resemble an Egyptian brand")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "brand-watch.json")
