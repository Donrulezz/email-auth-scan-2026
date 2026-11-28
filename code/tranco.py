"""Tranco top-1M list -> top N registrable domains (input for research.big_scan).

    python -m research.tranco                 # top 100,000 -> research/data/tranco/top-100000.txt
    python -m research.tranco --n 2000 --out research/data/big-scan-sample/domains.txt

Downloads the current list (https://tranco-list.eu/top-1m.csv.zip, latest list ID from /top-1m-id) and the Public
Suffix List into research/data/tranco/ (cached; plain HTTPS, no browser). Each Tranco entry is reduced to its
registrable domain (eTLD+1 by the PSL) and de-duplicated in rank order, so "www.example.co.uk" and "example.co.uk" become
one line. The zip is read in memory; nothing from it is extracted to disk.
"""
import argparse
import csv
import io
import json
import os
import sys
import time
import zipfile
from datetime import datetime, timezone

import requests

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(ROOT, "data", "tranco")
UA = "mailpassed-research/1.0 (+https://mailpassed.com)"
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
PSL_PATH = os.path.join(DATA, "public_suffix_list.dat")


def _get(url, timeout=60):
    r = requests.get(url, timeout=timeout, headers={"User-Agent": UA})
    r.raise_for_status()
    return r


# --- Public Suffix List (no third-party package needed) -------------------------------------------------------------
_psl = None


def _to_ascii(rule):
    try:
        return ".".join(lbl if lbl in ("*", "") or lbl.isascii() else lbl.encode("idna").decode() for lbl in rule.split("."))
    except UnicodeError:
        return None


def load_psl(max_age_days=30):
    """(rules, wildcards, exceptions) as sets of ASCII suffixes; the file is refreshed when older than max_age_days."""
    global _psl
    if _psl is not None:
        return _psl
    os.makedirs(DATA, exist_ok=True)
    fresh = os.path.exists(PSL_PATH) and time.time() - os.path.getmtime(PSL_PATH) < max_age_days * 86400
    if not fresh:
        try:
            body = _get(PSL_URL).content
            with open(PSL_PATH, "wb") as fh:
                fh.write(body)
        except requests.RequestException:
            if not os.path.exists(PSL_PATH):
                raise
    rules, wild, exc = set(), set(), set()
    with open(PSL_PATH, encoding="utf-8") as fh:
        for line in fh:
            # ICANN section only: "user.github.io" or "_spf.x.herokuapp.com" belong to the operator who controls the DNS
            # (github.io / herokuapp.com), and registry-level ownership is what the RDAP takeover check needs.
            if "===BEGIN PRIVATE DOMAINS===" in line:
                break
            line = line.strip().split()[0] if line.strip() else ""
            if not line or line.startswith("//"):
                continue
            rule = _to_ascii(line.lower().lstrip("!"))
            if not rule:
                continue
            if line.startswith("!"):
                exc.add(rule)
            elif rule.startswith("*."):
                wild.add(rule[2:])
            else:
                rules.add(rule)
    _psl = (rules, wild, exc)
    return _psl


def public_suffix(name):
    """Longest matching PSL rule (with the implicit '*' default rule) for a lower-case ASCII name."""
    rules, wild, exc = load_psl()
    labels = name.split(".")
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        if cand in exc:  # "!city.kawasaki.jp" -> suffix is "kawasaki.jp"
            return ".".join(labels[i + 1:])
        if cand in rules:
            return cand
        if i + 1 < len(labels) and ".".join(labels[i + 1:]) in wild:
            return cand
    return labels[-1]


def registrable(name):
    """eTLD+1 ('www.bbc.co.uk' -> 'bbc.co.uk'); None for a bare public suffix or an empty name."""
    name = (name or "").strip().lower().rstrip(".")
    if not name or ".." in name:
        return None
    suffix = public_suffix(name)
    if name == suffix:
        return None
    rest = name[: -len(suffix) - 1]
    return rest.rsplit(".", 1)[-1] + "." + suffix


# --- Tranco ----------------------------------------------------------------------------------------------------------
def download(list_id=None):
    """Path of the cached zip for list_id (latest when None); downloads it once."""
    os.makedirs(DATA, exist_ok=True)
    if not list_id:
        list_id = _get("https://tranco-list.eu/top-1m-id", timeout=30).text.strip()
    if not list_id.isalnum():
        raise SystemExit(f"unexpected Tranco list id: {list_id!r}")
    path = os.path.join(DATA, f"tranco-{list_id}.csv.zip")
    if not os.path.exists(path):
        # The "latest" URL serves the list behind /top-1m-id; the ID URL is the fallback (and the way to pin a list).
        urls = ["https://tranco-list.eu/top-1m.csv.zip", f"https://tranco-list.eu/download_daily/{list_id}"]
        for url in urls:
            try:
                body = _get(url, timeout=300).content
                zipfile.ZipFile(io.BytesIO(body)).testzip()
                break
            except (requests.RequestException, zipfile.BadZipFile):
                body = None
        if body is None:
            raise SystemExit("could not download the Tranco list")
        with open(path + ".part", "wb") as fh:
            fh.write(body)
        os.replace(path + ".part", path)
    return list_id, path


def top_registrable(zip_path, n):
    """First n unique registrable domains in rank order."""
    with zipfile.ZipFile(zip_path) as zf:
        member = next(m for m in zf.namelist() if m.endswith(".csv"))
        with zf.open(member) as raw:
            seen, out = set(), []
            for row in csv.reader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace")):
                if len(row) < 2:
                    continue
                reg = registrable(row[1])
                if reg and reg not in seen:
                    seen.add(reg)
                    out.append(reg)
                    if len(out) >= n:
                        break
    return out


def main():
    ap = argparse.ArgumentParser(description="Tranco top-1M -> top N registrable domains")
    ap.add_argument("--n", type=int, default=100000)
    ap.add_argument("--out", help="default: research/data/tranco/top-<N>.txt")
    ap.add_argument("--list-id", help="pin a specific Tranco list ID (default: latest)")
    a = ap.parse_args()
    list_id, path = download(a.list_id)
    domains = top_registrable(path, a.n)
    out = a.out or os.path.join(DATA, f"top-{a.n}.txt")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(domains) + "\n")
    meta = {"list_id": list_id, "source": f"https://tranco-list.eu/list/{list_id}/1000000", "zip": os.path.basename(path),
            "n": len(domains), "written": datetime.now(timezone.utc).isoformat(timespec="seconds"), "out": out}
    with open(os.path.splitext(out)[0] + ".meta.json", "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=1)
    print(f"Tranco list {list_id}: {len(domains)} registrable domains -> {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
