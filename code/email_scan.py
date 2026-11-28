"""Bulk email-authentication scan for the mailpassed.com research report (public DNS only, nothing else is touched).

    python -m research.email_scan domains.txt out.jsonl [--workers 24]

One line per domain in, one JSON object per domain out: MX hosts, SPF records + DNS-lookup count, DMARC policy,
MTA-STS / TLS-RPT presence. "unknown" means DNS did not answer (kept apart from "missing", same rule as the checker).
"""
import argparse
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache

from email_audit import DnsUnavailable, mx, tags, txt, txt_soft


@lru_cache(maxsize=20000)
def _spf_of(name):
    """SPF record of an include target; cached because a few providers (Google, Microsoft...) appear everywhere."""
    recs = [r for r in txt_soft(name) if r.lower().startswith("v=spf1")]
    return recs[0] if recs else None


def lookups(record, seen=None, depth=0):
    # Same counting as services.email_audit.spf_lookups, but with the include cache and a depth guard.
    seen = seen if seen is not None else set()
    count = 0
    for raw in record.split()[1:]:
        term = raw.lower().lstrip("+-~?")
        if term.startswith(("include:", "redirect=")):
            count += 1
            target = re.split("[:=]", term, maxsplit=1)[1]
            if target not in seen and depth < 10:
                seen.add(target)
                nested = _spf_of(target)
                if nested:
                    count += lookups(nested, seen, depth + 1)
        elif re.match(r"(a|mx|ptr)([:/]|$)", term) or term.startswith("exists:"):
            count += 1
    return count


def scan(domain):
    r = {"domain": domain}
    try:
        r["mx"] = [h for _, h in mx(domain)]
    except DnsUnavailable:
        r["mx"] = "unknown"
    try:
        spf = [t for t in txt(domain) if t.lower().startswith("v=spf1")]
        r["spf"] = spf
        if len(spf) == 1:
            rec = spf[0].lower().split()
            r["spf_all"] = next((t for t in rec if t.endswith("all")), None)
            r["spf_lookups"] = lookups(spf[0])
    except DnsUnavailable:
        r["spf"] = "unknown"
    try:
        dm = [t for t in txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
        r["dmarc_count"] = len(dm)
        if dm:
            t = tags(dm[0])
            r["dmarc_p"] = t.get("p", "").lower() or "invalid"
            r["dmarc_sp"] = t.get("sp", "").lower() or None
            r["dmarc_pct"] = t.get("pct")
            r["dmarc_rua"] = bool(t.get("rua"))
    except DnsUnavailable:
        r["dmarc_count"] = "unknown"
    r["mta_sts"] = any(t.lower().startswith("v=stsv1") for t in txt_soft(f"_mta-sts.{domain}"))
    r["tls_rpt"] = any(t.lower().startswith("v=tlsrptv1") for t in txt_soft(f"_smtp._tls.{domain}"))
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("domains")
    ap.add_argument("out")
    ap.add_argument("--workers", type=int, default=24)
    a = ap.parse_args()
    domains = [d.strip().lower() for d in open(a.domains, encoding="utf-8") if d.strip()]
    done = 0
    with open(a.out, "w", encoding="utf-8") as fh, ThreadPoolExecutor(a.workers) as pool:
        futs = {pool.submit(scan, d): d for d in domains}
        for f in as_completed(futs):
            try:
                fh.write(json.dumps(f.result()) + "\n")
            except Exception as exc:  # one odd domain must not stop a 6,000-domain scan
                fh.write(json.dumps({"domain": futs[f], "error": type(exc).__name__}) + "\n")
            done += 1
            if done % 500 == 0:
                print(f"{done}/{len(domains)}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
