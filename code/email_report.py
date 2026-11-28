"""Turn research.email_scan output into the summary numbers behind mailpassed.com/research/... (aggregates only:
the report never names individual domains).

    python -m research.email_report india.jsonl gov.jsonl global.jsonl > services/web/research_india_2026.json
"""
import json
import sys
from collections import Counter

PROVIDERS = [("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
             ("outlook.com", "Microsoft 365"), ("zoho", "Zoho Mail"), ("mimecast", "Mimecast"),
             ("pphosted.com", "Proofpoint"), ("secureserver.net", "GoDaddy"), ("titan.email", "Titan"),
             ("hostinger", "Hostinger"), ("rediffmail", "Rediffmail"), ("netcore", "Netcore"),
             ("mx.cloudflare.net", "Cloudflare Email Routing"), ("amazonaws.com", "Amazon SES/WorkMail"),
             ("yandex", "Yandex"), ("protonmail", "Proton")]


def pct(n, d):
    return round(100 * n / d, 1) if d else 0.0


def provider(mx_hosts):
    for frag, name in PROVIDERS:
        if any(frag in h for h in mx_hosts):
            return name
    return "Other / own servers"


def summarize(path):
    rows = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
    ok = [r for r in rows if "error" not in r and r.get("mx") != "unknown" and r.get("spf") != "unknown"
          and r.get("dmarc_count") != "unknown"]
    mail = [r for r in ok if r["mx"] and r["mx"] != [""]]  # receives mail (null MX "0 ." counts as no mail)
    n = len(mail)
    c = Counter()
    for r in mail:
        spf = r["spf"]
        c["spf_none"] += not spf
        c["spf_multi"] += len(spf) > 1
        if len(spf) == 1:
            c["spf_plusall"] += r.get("spf_all") in ("+all", "all")
            c["spf_over10"] += (r.get("spf_lookups") or 0) > 10
            c["spf_hard"] += r.get("spf_all") == "-all"
        spf_ok = len(spf) == 1 and r.get("spf_all") not in ("+all", "all") and (r.get("spf_lookups") or 0) <= 10
        c["spf_ok"] += spf_ok
        p = r.get("dmarc_p") if r.get("dmarc_count") == 1 else None
        c["dmarc_none_record"] += r.get("dmarc_count") == 0
        c["dmarc_multi"] += (r.get("dmarc_count") or 0) > 1
        c["dmarc_p_none"] += p == "none"
        c["dmarc_quarantine"] += p == "quarantine"
        c["dmarc_reject"] += p == "reject"
        c["dmarc_rua"] += bool(r.get("dmarc_rua"))
        enforced = p in ("quarantine", "reject") and r.get("dmarc_pct") in (None, "100")
        c["enforced"] += enforced
        c["basics"] += spf_ok and p in ("none", "quarantine", "reject")
        c["mta_sts"] += r["mta_sts"]
        c["tls_rpt"] += r["tls_rpt"]
    prov = Counter(provider(r["mx"]) for r in mail)
    no_mail = [r for r in ok if not r["mx"] or r["mx"] == [""]]
    parked_locked = sum(1 for r in no_mail if r["spf"] == ["v=spf1 -all"] or (r.get("dmarc_p") == "reject"))
    return {
        "scanned": len(rows), "answered": len(ok), "receive_mail": n,
        "pct": {k: pct(v, n) for k, v in c.items()},
        "providers": [(name, pct(cnt, n)) for name, cnt in prov.most_common(8)],
        "no_mail_domains": len(no_mail), "no_mail_locked_pct": pct(parked_locked, len(no_mail)),
    }


if __name__ == "__main__":
    labels = ["india", "gov", "global"]
    out = {label: summarize(path) for label, path in zip(labels, sys.argv[1:4])}
    json.dump(out, sys.stdout, indent=1)
