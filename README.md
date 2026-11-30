# Email authentication scans, October 2026 (SPF, DKIM, DMARC, MTA-STS)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24679360.svg)](https://doi.org/10.5281/zenodo.24679360)

Aggregate results and the scanner code behind two public reports on [mailpassed.com](https://mailpassed.com):

- **Top 100,000 domains** (Tranco list, scanned 25 Oct 2026): SPF lookup limits, dangling SPF includes, the DMARC `pct=` tag after RFC 9989, and MTA-STS on Microsoft 365. Report pages: [SPF 10-lookup limit](https://mailpassed.com/research/spf-10-lookup-limit-top-100k), [DMARC pct= after RFC 9989](https://mailpassed.com/research/dmarc-pct-rfc-9989-top-100k), [Microsoft 365 MTA-STS trap](https://mailpassed.com/research/microsoft-365-mta-sts-mx-microsoft-trap).
- **India, government and global sample** (6,500 domains, scanned 23 Oct 2026): 3,000 top Indian domains, 500 Indian government domains and 3,000 global domains. Report: [India email security 2026](https://mailpassed.com/research/india-email-security-2026).

Only public DNS was queried (plus one HTTPS GET of the public MTA-STS policy file where a domain publishes one). **No individual domain is named** in the data or the reports: the files here are aggregates only.

## Headline numbers

Top 100k (live domains: 99,704):

| Measure | Count | Share |
|---|---:|---:|
| Domains with an SPF record | 71,313 | 71.5% of live domains |
| SPF at 9-10 DNS lookups (near the RFC 7208 limit) | 5,296 | 7.4% of SPF domains |
| SPF over 10 lookups (receivers may return permerror) | 2,087 | 2.9% of SPF domains |
| SPF include pointing at a name that no longer exists | 909 | 1.3% of SPF domains |
| Domains with a DMARC record | 59,908 | 60.1% of live domains |
| DMARC records still carrying `pct=` | 18,857 | 31.5% of DMARC domains |
| Domains publishing MTA-STS | 2,071 | 2.1% of live domains |

India sample: of 2,057 top Indian domains that receive mail, 32.8% publish no DMARC record and 31.1% enforce DMARC (quarantine or reject). Full breakdowns, by provider and by group, are in `data/`.

## Files

| Path | What |
|---|---|
| `data/top100k-2026-10-25-aggregates.json` | Overview and five findings for the top-100k scan, each count with its base |
| `data/india-gov-global-2026-10-23-aggregates.json` | Percentages per group (India, government, global) and mail-provider shares |
| `code/big_scan.py` | The top-100k scanner (SPF tree with RFC 7208 lookup counting, DMARC tags, MTA-STS policy fetch and certificate check, TLS-RPT) |
| `code/email_scan.py`, `code/email_report.py` | The 6,500-domain scan and the script that turns its output into the aggregates |
| `code/email_audit.py`, `code/tranco.py` | DNS helpers and the registrable-domain / Tranco list helper |

## Method and limits

- Domain lists: Tranco top list (registrable domains) for the 100k scan; for the India sample, top `.in` domains, Indian government domains and a global set.
- "Unknown" (the resolver did not answer) is kept apart from "missing": 377 of 99,704 live domains had at least one field unknown.
- SPF lookups are counted as RFC 7208 section 4.6.4 describes (include, a, mx, ptr, exists, redirect; nested includes count).
- A DNS scan sees configuration, not mail flow: a domain over the SPF limit may still deliver if DKIM aligns. Numbers describe these lists on these dates, not the whole internet.
- Scans are a snapshot; records change daily.

## Running the scanner

Python 3.11+, `pip install dnspython requests certifi cryptography`. Then, from `code/`:

```
python big_scan.py domains.txt out.jsonl --workers 16
python email_scan.py domains.txt out.jsonl
python email_report.py india.jsonl gov.jsonl global.jsonl > aggregates.json
```

Please scan responsibly: modest query rates, your own resolver where possible.

## Licence and citation

Code: MIT. Data (`data/`): CC BY 4.0. Archived on Zenodo with a DOI. Please cite as: Agarwal, A. (2026). *Email authentication scans, October 2026: SPF, DMARC and MTA-STS across the top 100,000 domains and 6,500 Indian and global domains* [Data set]. Zenodo. https://doi.org/10.5281/zenodo.24679360

That DOI always points to the latest version; version 1.0.0 alone is https://doi.org/10.5281/zenodo.24679361.

Questions or corrections: hello@mailpassed.com or an issue in this repository.
