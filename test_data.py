#!/usr/bin/env python3
"""Schema and safety validation for community.json and windows-builds-seed.json."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
PHONE_RE = re.compile(r"^\+?\d{7,15}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
BUILD_RE = re.compile(r"^\d{5}$")


def check_community(data: dict) -> None:
    assert isinstance(data, dict), "community.json must be an object"
    assert set(data.keys()) <= {"domains", "phones"}, f"unexpected keys: {set(data.keys())}"

    domains = data.get("domains", [])
    assert isinstance(domains, list), "domains must be a list"
    seen_d = set()
    for row in domains:
        assert isinstance(row, dict), f"domain entry must be object: {row}"
        d = row.get("d", "")
        assert isinstance(d, str) and DOMAIN_RE.match(d.lower()), f"invalid domain: {d!r}"
        assert d.lower() not in seen_d, f"duplicate domain: {d}"
        seen_d.add(d.lower())
        assert row.get("src", "watch") == "watch", f"unknown source: {row}"
        if "at" in row:
            assert isinstance(row["at"], str) and DATE_RE.match(row["at"]), f"bad date: {row['at']!r}"

    phones = data.get("phones", [])
    assert isinstance(phones, list), "phones must be a list"
    seen_p = set()
    for row in phones:
        assert isinstance(row, dict), f"phone entry must be object: {row}"
        p = row.get("p", "")
        assert isinstance(p, str) and PHONE_RE.match(p), f"invalid phone: {p!r}"
        assert p not in seen_p, f"duplicate phone: {p}"
        seen_p.add(p)
        if "at" in row:
            assert isinstance(row["at"], str) and DATE_RE.match(row["at"]), f"bad date: {row['at']!r}"


def check_windows_seed(data: dict) -> None:
    assert isinstance(data, dict) and data, "windows-builds-seed.json must be a non-empty object"
    for build, rows in data.items():
        if build.startswith("_"):
            continue
        assert BUILD_RE.match(build), f"invalid Windows build key: {build!r}"
        assert isinstance(rows, list) and rows, f"build {build} must have a non-empty list"
        for row in rows:
            assert isinstance(row, dict), f"invalid row in {build}: {row}"
            assert isinstance(row.get("ubr"), int) and row["ubr"] >= 0, f"bad ubr in {build}: {row}"
            assert isinstance(row.get("date"), str) and DATE_RE.match(row["date"]), f"bad date in {build}: {row}"


def check_app_floors(data: dict) -> None:
    """A wrong entry here warns everyone who has the app, so every one needs a source, and "exploited" a strong one."""
    seen = set()
    for x in data["apps"]:
        assert set(x) <= {"pkg", "min", "minName", "fixed", "ref", "smsOnly", "zeroClick", "exploited", "source"}, f"unknown field: {x}"
        assert re.fullmatch(r"[A-Za-z]\w*(\.[A-Za-z]\w*)+", x["pkg"]) and x["pkg"] not in seen, f"bad or repeated package: {x}"
        seen.add(x["pkg"])
        assert ("min" in x) != ("minName" in x), f"one of min and minName: {x}"
        assert "min" not in x or (type(x["min"]) is int and x["min"] > 0), f"min must be a versionCode: {x}"
        assert "minName" not in x or re.fullmatch(r"\d+(\.\d+){1,4}", x["minName"]), f"minName must be a version like 2.26.7.11: {x}"
        assert re.fullmatch(r"\d{4}-\d{2}(-\d{2})?", x["fixed"]) and x["ref"], f"fixed and ref are needed: {x}"
        assert x["source"].startswith("https://"), f"a source is needed: {x}"
        assert all(type(x.get(k, False)) is bool for k in ("smsOnly", "zeroClick", "exploited")), f"flags are true or false: {x}"
        assert not x.get("exploited") or re.search(r"cisa\.gov|google\.com|android\.com", x["source"]), f"exploited needs CISA or Google as its source: {x}"


def main() -> int:
    floors = json.loads((ROOT / "app_floors.json").read_text(encoding="utf-8"))
    check_app_floors(floors)
    print(f"ok - app_floors.json ({len(floors['apps'])} apps)")
    comm = json.loads((ROOT / "community.json").read_text(encoding="utf-8"))
    check_community(comm)
    seed = json.loads((ROOT / "windows-builds-seed.json").read_text(encoding="utf-8"))
    check_windows_seed(seed)
    print(f"ok - community.json ({len(comm.get('domains', []))} domains, {len(comm.get('phones', []))} phones) and windows-builds-seed.json valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
