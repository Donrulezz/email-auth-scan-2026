"""Email authentication audit for a domain → Markdown report with exact DNS fixes.

Checks MX, SPF (incl. the 10-lookup limit), DKIM (common selectors), DMARC, MTA-STS, TLS-RPT and BIMI,
and maps the result to Gmail / Yahoo / Microsoft bulk-sender requirements.

Usage (from the project root):
    python -m services.email_audit example.com
    python -m services.email_audit example.com --selectors s1,mykey --out reports/example.md
"""
import argparse
import re
import sys
from datetime import datetime, timezone

import dns.dnssec
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.reversename
import requests

SELECTORS = [
    "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "default", "dkim", "mail", "smtp",
    "zmail", "zoho", "protonmail", "protonmail2", "protonmail3", "titan1", "hostingermail-a", "hostingermail-b", "hostingermail-c",
    "mandrill", "mte1", "mailjet", "sendgrid", "smtpapi", "amazonses", "hs1", "hs2", "sig1", "fm1", "fm2",
    "fm3", "everlytickey1", "everlytickey2", "brevo1", "brevo2", "km1", "km2", "kl", "kl2", "secureserver1", "secureserver2", "krs", "pic", "mx", "zendesk1", "zendesk2", "litesrv", "ctct1", "ctct2", "cka", "mailo", "key1", "key2", "dk", "x",
    "privateemail", "s1-ionos", "s2-ionos", "acdkim1", "acdkim2", "fwdkim1", "intercom",
    "strong1", "strong2", "squarespace", "cm", "200608",
]

# MX host fragment → (provider, SPF include, DKIM selectors it publishes)
PROVIDERS = [
    ("google.com", "Google Workspace", "include:_spf.google.com", ["google"]),
    ("googlemail.com", "Google Workspace", "include:_spf.google.com", ["google"]),
    ("outlook.com", "Microsoft 365", "include:spf.protection.outlook.com", ["selector1", "selector2"]),
    # Zoho documents include:zohomail.* since 2025; the older zoho.* includes still resolve.
    ("zoho.in", "Zoho Mail (IN)", "include:zohomail.in", ["zmail"]),
    ("zoho.eu", "Zoho Mail (EU)", "include:zohomail.eu", ["zmail"]),
    ("zoho.com", "Zoho Mail", "include:zohomail.com", ["zmail"]),
    ("protonmail.ch", "Proton Mail", "include:_spf.protonmail.ch", ["protonmail", "protonmail2", "protonmail3"]),
    ("titan.email", "Titan", "include:spf.titan.email", ["titan1"]),
    # Hostinger publishes three CNAMEs (hostingermail-a/-b/-c); the standby ones show an empty key (p=).
    ("hostinger.com", "Hostinger Mail", "include:_spf.mail.hostinger.com", ["hostingermail-a", "hostingermail-b", "hostingermail-c"]),
    ("secureserver.net", "GoDaddy", "include:secureserver.net", ["secureserver1", "secureserver2"]),
    # Namecheap Private Email: selector "privateemail" for plans bought from 2 Jun 2026, "default" before.
    ("privateemail.com", "Namecheap Private Email", "include:spf.privateemail.com", ["privateemail", "default"]),
    # IONOS: mx00.ionos.com = US accounts; country hosts (ionos.de/.co.uk/.es/...) = EU accounts with the EU include.
    ("ionos.com", "IONOS (US)", "include:_spf-us.ionos.com", ["s1-ionos", "s2-ionos"]),
    ("ionos.", "IONOS (EU)", "include:_spf-eu.ionos.com", ["s1-ionos", "s2-ionos"]),
    ("messagingengine.com", "Fastmail", "include:spf.messagingengine.com", ["fm1", "fm2", "fm3"]),
    ("yandex", "Yandex 360", "include:_spf.yandex.net", ["mail"]),
    ("mx.cloudflare.net", "Cloudflare Email Routing", "include:_spf.mx.cloudflare.net", ["cf2024-1"]),
]

# Public resolvers give the same answers everywhere; a slow local/ISP resolver caused false "record missing" results.
resolver = dns.resolver.Resolver(configure=False)
resolver.nameservers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
resolver.timeout = 4
resolver.lifetime = 10


class DnsUnavailable(Exception):
    """DNS did not answer (timeout/SERVFAIL) — the record's presence is unknown, not missing."""


def _resolve(name, rtype):
    """Answer records, [] when the name/record truly doesn't exist, DnsUnavailable when DNS keeps failing."""
    for _ in range(3):
        try:
            return list(resolver.resolve(name, rtype))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            continue
    raise DnsUnavailable(f"{rtype} {name}")


def txt(name):
    return ["".join(part.decode() for part in r.strings) for r in _resolve(name, "TXT")]


def txt_soft(name):
    """For best-effort probes (DKIM selectors, nested SPF): treat DNS failures as 'nothing found'."""
    try:
        return txt(name)
    except DnsUnavailable:
        return []


def mx_ips(mx_records):
    """(host, IPv4) for each MX host; best effort, DNS failures just skip the host."""
    out = []
    for _, host in mx_records:
        try:
            out += [(host, r.to_text()) for r in _resolve(host, "A")[:1]]
        except DnsUnavailable:
            continue
    return out


def ptr_confirmed(ip):
    """True when the IP has a PTR name that resolves back to the same IP (forward-confirmed reverse DNS)."""
    try:
        names = [r.to_text().rstrip(".") for r in _resolve(dns.reversename.from_address(ip).to_text(), "PTR")]
        return any(ip in {a.to_text() for a in _resolve(n, "A")} for n in names[:3])
    except DnsUnavailable:
        return True  # unknown is not a finding


def mx(domain):
    return sorted((r.preference, str(r.exchange).rstrip(".").lower()) for r in _resolve(domain, "MX"))


# RFC 8914 Extended DNS Error names that explain a DNSSEC failure (1.1.1.1 sends them with SERVFAIL).
EDE_NAMES = {1: "Unsupported DNSKEY Algorithm", 2: "Unsupported DS Digest Type", 5: "DNSSEC Indeterminate",
             6: "DNSSEC Bogus", 7: "Signature Expired", 8: "Signature Not Yet Valid", 9: "DNSKEY Missing",
             10: "RRSIGs Missing", 11: "No Zone Key Bit Set", 12: "NSEC Missing"}
SHA1_ALGS = {5, 7}  # RSASHA1, RSASHA1-NSEC3-SHA1: RFC 9905 (Nov 2025) says stop signing with them
DNSSEC_PAGE = "https://mailpassed.com/errors/certificate-renewal-dnssec-caa-servfail"


def _raw(name, rtype, cd=False):
    """DNSSEC-aware query to a validating resolver; cd=True (checking disabled) returns the data even when validation fails."""
    q = dns.message.make_query(name, rtype, want_dnssec=True, payload=1232)
    if cd:
        q.flags |= dns.flags.CD
    for server in resolver.nameservers[:2]:
        for _ in range(2):
            try:
                r = dns.query.udp(q, server, timeout=4)
                return dns.query.tcp(q, server, timeout=6) if r.flags & dns.flags.TC else r
            except (dns.exception.DNSException, OSError):
                continue
    return None


def _records(r, rtype):
    return [rd for rrset in (r.answer if r else []) if rrset.rdtype == rtype for rd in rrset]


def _ede(r):
    notes = [EDE_NAMES.get(o.code, f"EDE {int(o.code)}") + (f": {o.text}" if o.text else "")
             for o in (r.options if r else []) if isinstance(o, dns.edns.EDEOption)]
    return "; ".join(notes) or "SERVFAIL"


def _ds_digest(name, key, ds):
    """Digest of `key` in the DS's digest type; validating=True so old SHA-1 DS records can still be compared."""
    try:
        return dns.dnssec.make_ds(f"{name}.", key, dns.dnssec.DSDigest(ds.digest_type), validating=True).digest
    except (ValueError, dns.dnssec.UnsupportedAlgorithm, dns.dnssec.DeniedByPolicy):
        return None


def _alg(n):
    try:
        return f"{n} ({dns.dnssec.Algorithm(n).name})"
    except ValueError:
        return str(n)


def dnssec_caa(domain):
    """(DNSSEC check, CAA check, fix or None). Since 15 Mar 2026 every public CA must validate DNSSEC for its CAA and
    domain-validation lookups (CA/B Forum ballot SC-085), so a broken chain blocks certificate renewal at every CA."""
    soa = _raw(domain, "SOA")
    if soa is None:
        miss = ("unknown", "Could not verify: DNS did not answer. Re-run the check in a minute.")
        return miss, miss, None
    # A subdomain (mail.example.com) has no SOA of its own: the authority section names the zone that holds its DS.
    zone = next((rrset.name.to_text().rstrip(".") for rrset in soa.answer + soa.authority
                 if rrset.rdtype == dns.rdatatype.SOA), domain)
    ds = _records(_raw(zone, "DS"), dns.rdatatype.DS)
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):  # a bogus zone hides its own apex too: look for the DS above a subdomain
        if ds or soa.rcode() != dns.rcode.SERVFAIL:
            break
        zone = ".".join(labels[i:])
        ds = _records(_raw(zone, "DS"), dns.rdatatype.DS)
    if soa.rcode() == dns.rcode.SERVFAIL:
        if not ds or (_raw(domain, "SOA", cd=True) or soa).rcode() != dns.rcode.NOERROR:
            miss = ("unknown", "Could not verify: your nameservers did not answer (SERVFAIL). Re-run the check in a minute.")
            return miss, miss, None
        keys = _records(_raw(zone, "DNSKEY", cd=True), dns.rdatatype.DNSKEY)
        ksks = [k for k in keys if k.flags & 1] or keys  # SEP bit = key-signing key
        matching = [d for d in ds for k in keys if d.algorithm == k.algorithm and _ds_digest(zone, k, d) == d.digest]
        current = "\n".join(f"{zone}. DS {d.key_tag} {d.algorithm} {d.digest_type} {d.digest.hex().upper()}" for d in ds)
        if not keys:
            fix = ("DNSSEC", f"At your domain registrar, delete the DS record(s) for `{zone}`: your DNS host doesn't sign "
                             "the zone (no DNSKEY), so resolvers reject every answer", current)
        elif not matching:
            new = "\n".join(f"{zone}. DS {dns.dnssec.make_ds(f'{zone}.', k, 'SHA256').to_text().upper()}" for k in ksks)
            fix = ("DNSSEC", f"At your domain registrar, replace the DS record for `{zone}` with the one for the key your "
                             "DNS host signs with now, or delete the DS to turn DNSSEC off. New DS (key tag, algorithm, "
                             "digest type, digest):", new)
        else:
            fix = ("DNSSEC", f"The DS matches, but the signatures fail: ask your DNS host to re-sign `{zone}`, or delete "
                             "these DS records at the registrar to turn DNSSEC off until it's fixed", current)
        why = _ede(soa)
        return (("fail", f"Broken ({why}). Validating resolvers (1.1.1.1, 8.8.8.8, Quad9 and many mail providers) reject its answers, "
                         "so mail to it is deferred, and no CA can issue or renew its certificates (CA rule since 15 Mar "
                         f"2026). Guide: {DNSSEC_PAGE}"),
                ("fail", "Can't be read while DNSSEC is broken; CAs treat that as a refusal to issue"), fix)
    if not ds:
        dnssec = ("info", "Not enabled (optional). CAs only validate DNSSEC on domains that turn it on.")
    elif soa.flags & dns.flags.AD:
        algs = sorted({d.algorithm for d in ds})
        old = [a for a in algs if a in SHA1_ALGS]
        dnssec = ("warn", f"Valid, but signed with SHA-1 algorithm {', '.join(map(_alg, old))}: RFC 9905 says to stop "
                          "signing with it, and validators that refuse SHA-1 treat the zone as unsigned. Move to algorithm "
                          "13 (ECDSAP256SHA256).") if old else \
            ("ok", f"Signed and valid, algorithm {', '.join(map(_alg, algs))}")
    else:
        dnssec = ("warn", f"A DS record exists, but resolvers treat the zone as unsigned ({_ede(soa)}). Check the "
                          "algorithm and the DS at your registrar.")
    caa_resp, fix = _raw(domain, "CAA"), None
    if caa_resp is None:
        caa = ("unknown", "Could not verify: DNS did not answer. Re-run the check in a minute.")
    elif caa_resp.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        caa = ("fail", f"The CAA lookup fails ({dns.rcode.to_text(caa_resp.rcode())}: {_ede(caa_resp)}). CAs must "
                       f"refuse to issue when it does, so certificate renewals fail. Guide: {DNSSEC_PAGE}")
        fix = ("CAA", f"Ask your DNS host to answer CAA queries for `{domain}`: an empty answer is fine, an error blocks "
                      "every certificate. Test it with:", f"dig CAA {domain} @1.1.1.1")
    else:
        recs = _records(caa_resp, dns.rdatatype.CAA)
        allowed = sorted({(r.value.decode(errors="replace").split(";")[0].strip() or ";") for r in recs
                          if r.tag.decode().lower() in ("issue", "issuewild")})
        caa = ("info", "None: any CA may issue certificates for this domain (optional)") if not recs else \
            ("ok", f"Only these CAs may issue: {', '.join(allowed)}. Add a CA here before switching to it.") if allowed else \
            ("ok", f"{len(recs)} CAA record(s), no issue tag")
    return dnssec, caa, fix


def spf_lookups(record, seen=None):
    """Count DNS-querying mechanisms, following include/redirect (RFC 7208 limit: 10)."""
    seen = seen if seen is not None else set()
    count = 0
    for raw in record.split()[1:]:
        term = raw.lower().lstrip("+-~?")
        if term.startswith(("include:", "redirect=")):
            count += 1
            target = re.split("[:=]", term, maxsplit=1)[1]
            if target not in seen:
                seen.add(target)
                nested = [r for r in txt_soft(target) if r.lower().startswith("v=spf1")]
                if nested:
                    count += spf_lookups(nested[0], seen)
        elif re.match(r"(a|mx|ptr)([:/]|$)", term) or term.startswith("exists:"):
            count += 1
    return count


SECOND_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "net.in", "org.in", "gov.in",
                "co.jp", "co.nz", "co.za", "com.br", "com.mx", "com.sg", "com.tr", "com.cn", "com.hk", "co.kr", "com.ar"}


def org_domain(name):
    labels = name.lower().rstrip(".").split(".")
    return ".".join(labels[-(3 if ".".join(labels[-2:]) in SECOND_LEVEL else 2):])


def dangling_includes(targets):
    """(target, problem) for include/redirect targets that break SPF: no SPF record there (receivers return permerror for
    the whole record), or a parent domain that isn't registered at all - anyone could register it and send as you.
    DNS failures are skipped (unknown is not a finding). Macro targets (%{...}) can't be checked and are skipped."""
    out = []
    for t in sorted(targets):
        if "%" in t:
            continue
        try:
            recs = [r for r in txt(t) if r.lower().startswith("v=spf1")]
        except DnsUnavailable:
            continue
        if recs:
            continue
        parent = org_domain(t)
        labels = parent.split(".")
        restricted = labels[-1] in ("gov", "mil", "edu", "int") or (len(labels) >= 3 and labels[-2] in
                                                                    ("gov", "govt", "gob", "gouv", "go", "mil", "edu", "ac"))
        try:  # restricted namespaces (gov.sg, ac.uk, .gov…) can't be registered by the public: a dead include, not a takeover
            unregistered = not restricted and not _resolve(parent, "NS") and not _resolve(parent, "SOA")
        except DnsUnavailable:
            unregistered = False
        out.append((t, f"`include:{t}`: the domain {parent} is NOT registered - anyone can register it and send mail as you; "
                       "remove this include now" if unregistered else
                       f"`include:{t}` has no SPF record - receivers treat your whole SPF as broken (permerror); remove it"))
    return out


def cert_days_left(host, port=443):
    """Days until the HTTPS certificate of host expires; None when it can't be read (that's reported elsewhere)."""
    import socket
    import ssl
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            not_after = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
        return int((not_after - datetime.now(timezone.utc).timestamp()) // 86400)
    except (OSError, ssl.SSLError, KeyError, ValueError):
        return None


def mx_pattern_match(pattern, host):
    """RFC 8461 mx: matching - exact, or '*.' wildcard covering exactly one leftmost label."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern.startswith("*."):
        return host.count(".") >= pattern.count(".") and host.split(".", 1)[1] == pattern[2:]
    return pattern == host


def merge_spf(records, provider_include=None):
    """Union of several SPF records into one: mechanisms in order without duplicates, the provider include added if
    missing, and one `all` - the most lenient of the originals but at least ~all (so no real sender starts failing)."""
    terms, alls, redirects = [], [], []
    for rec in records:
        for raw in rec.split()[1:]:
            t = raw.lower()
            if re.fullmatch(r"[+\-~?]?all", t):
                alls.append(t.lstrip("+") if t.lstrip("+") != "all" else "+all")
            elif t.startswith("redirect="):
                redirects.append(raw)
            elif t not in (x.lower() for x in terms):
                terms.append(raw)
    if provider_include and provider_include.lower() not in (x.lower() for x in terms):
        terms.insert(0, provider_include)
    rank = ["-all", "~all", "?all", "+all"]
    end = max(alls + ["~all"], key=rank.index)
    tail = [redirects[0]] if len(redirects) == 1 and not alls else [end]
    return " ".join(["v=spf1"] + terms + tail)


def tags(record):
    return {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in record.split(";")) if k.strip()}


WEIGHTS = {"MX": 10, "SPF": 25, "DKIM": 25, "DMARC": 30, "MTA-STS": 5, "TLS-RPT": 3, "BIMI": 2}


def audit(domain, extra_selectors=()):
    domain = domain.strip().lower().rstrip(".")
    res = {"domain": domain, "checks": {}, "fixes": []}
    c, fixes = res["checks"], res["fixes"]

    # 6 Nov 2026: a made-up or mistyped domain got 40/100, DNS advice and "A DS record exists" (the DS of its parent zone).
    # NXDOMAIN on NS means the name doesn't exist, so there is nothing else to read. A DNS failure (None) changes nothing.
    ns = _raw(domain, "NS")
    if ns is not None and ns.rcode() == dns.rcode.NXDOMAIN:
        c.update(dict.fromkeys(WEIGHTS, ("unknown", "This domain doesn't exist in DNS (NXDOMAIN). Check the spelling.")))
        res.update(provider="Unknown", score=0, complete=False, nxdomain=True)
        return res
    unknown = "Could not verify: DNS did not answer. Re-run the check in a minute."
    dnssec, caa, dnssec_fix = dnssec_caa(domain)
    if dnssec_fix:
        fixes.append(dnssec_fix)
    if dnssec[0] == "fail":
        # Validating resolvers SERVFAIL every name in a bogus zone, so no other record can be read (and each lookup would
        # wait out its retries): say why, and lead with the DNSSEC fix.
        blocked = ("unknown", "Could not read: DNSSEC validation fails for this domain (see the DNSSEC row and its fix).")
        c.update(dict.fromkeys(WEIGHTS, blocked), DNSSEC=dnssec, CAA=caa)
        res.update(provider="Unknown", score=0, complete=False)
        return res
    try:
        mx_records, mx_known = mx(domain), True
    except DnsUnavailable:
        mx_records, mx_known = [], False
    # Null MX ("0 .", RFC 7505) = the owner already declared that the domain takes no mail.
    null_mx = any(not host for _, host in mx_records)
    mx_records = [r for r in mx_records if r[1]]
    provider = next(((name, inc, sels) for frag, name, inc, sels in PROVIDERS
                     if any(frag in host for _, host in mx_records)), None)
    res["provider"] = provider[0] if provider else ("Unknown" if mx_records or not mx_known else "No MX")
    # A domain with no MX usually sends no mail either: lock it down so nobody can spoof it.
    parked = mx_known and not mx_records
    if not mx_known:
        c["MX"] = ("unknown", unknown)
    elif null_mx and not mx_records:
        c["MX"] = ("ok", "Null MX (RFC 7505): the domain accepts no email.")
    else:
        c["MX"] = ("ok", ", ".join(h for _, h in mx_records)) if mx_records else \
            ("warn", "No MX records: the domain cannot receive email. If it also sends none, lock it down (see fixes).")
        # Self-hosted mail servers usually send too: Gmail refuses mail from IPs without forward-confirmed reverse DNS (5.7.25).
        no_ptr = [] if provider else [f"{h} ({ip})" for h, ip in mx_ips(mx_records[:2]) if not ptr_confirmed(ip)]
        if no_ptr:
            c["MX"] = ("warn", c["MX"][1] + "; no matching reverse DNS (PTR) for " + ", ".join(no_ptr) +
                       " - if this server also sends mail, Gmail rejects it (5.7.25); ask your host to set the PTR")
    if parked and not null_mx:
        fixes.append(("Null MX", f"If this domain never receives mail, add MX at `{domain}` (RFC 7505)", "0 ."))

    try:
        spf = [r for r in txt(domain) if r.lower().startswith("v=spf1")]
    except DnsUnavailable:
        spf = None
    suggested_spf = "v=spf1 -all" if parked else \
        f"v=spf1 {provider[1] if provider else 'include:<your-email-provider>'} -all"
    if spf is None:
        c["SPF"] = ("unknown", unknown)
    elif not spf:
        c["SPF"] = ("fail", "No SPF record.")
        where = f"Add TXT at `{domain}`" + (" - ONLY if nothing (website, shop, CRM, newsletter) sends mail as this domain; "
                                             "otherwise list those senders instead of -all" if parked else "")
        fixes.append(("SPF", where, suggested_spf))
    elif len(spf) > 1:
        c["SPF"] = ("fail", f"{len(spf)} SPF records found - receivers treat this as a permanent error.")
        merged = merge_spf(spf, provider[1] if provider else None)
        fixes.append(("SPF", f"Merge into ONE TXT record at `{domain}` (keeps every sender; {spf_lookups(merged)} DNS lookups)",
                      merged))
    else:
        record, notes, status = spf[0], [], "ok"
        included = set()  # every include/redirect target reached, nested ones too
        lookups = spf_lookups(record, included)
        if lookups > 10:
            status = "fail"
            notes.append(f"{lookups} DNS lookups (limit 10) - SPF breaks with permerror")
        if re.search(r"(^|\s)\+?all\b", record):
            status = "fail"
            notes.append("`+all` lets anyone send as you")
        elif "?all" in record:
            status = "warn"
            notes.append("`?all` is neutral - no protection")
        elif "~all" in record:
            notes.append("`~all` (softfail) - fine with DMARC; `-all` is stricter")
        if "ptr" in record.lower():
            status = "warn" if status == "ok" else status
            notes.append("`ptr` is deprecated")
        terms = record.split()[1:]
        ends = [i for i, t in enumerate(terms) if re.fullmatch(r"[+\-~?]?all", t.lower())]
        if ends and ends[0] < len(terms) - 1:
            status = "warn" if status == "ok" else status
            notes.append("terms after `all` are ignored by receivers")
        incs = [t.lower() for t in terms if t.lower().startswith("include:")]
        if len(incs) != len(set(incs)):
            status = "warn" if status == "ok" else status
            notes.append("the same include is listed twice (wastes lookups)")
        if ends and any(t.lower().startswith("redirect=") for t in terms):
            notes.append("`redirect=` is ignored when the record has an `all`")
        if len(record.encode()) > 450:
            status = "warn" if status == "ok" else status
            notes.append(f"record is {len(record.encode())} bytes - over ~450 some receivers' DNS answers get truncated")
        for target, problem in dangling_includes(included):
            status = "fail"
            notes.append(problem)
        fixed = record
        if provider and provider[1].split(":", 1)[1] not in included:
            status = "warn" if status == "ok" else status
            notes.append(f"does not include {provider[0]} ({provider[1]})")
            fixed = re.sub(r"\s([-~?+]?all)\b", f" {provider[1]} \\1", fixed) if re.search(r"\sall\b|[-~?+]all\b", fixed) \
                else f"{fixed} {provider[1]} ~all"
        fixed = re.sub(r"\s\+?all\b|\s\?all\b", " ~all", fixed)
        c["SPF"] = (status, f"`{record}` ({lookups} lookups)" + ("; " + "; ".join(notes) if notes else ""))
        if lookups > 10:
            fixes.append(("SPF", f"Flatten or remove includes at `{domain}` to get under 10 lookups (drop senders you no longer use, or replace includes with ip4:/ip6: ranges)", record))
        elif status != "ok":
            fixes.append(("SPF", f"Update the TXT record at `{domain}` (keeps your existing senders)", fixed))

    selectors = list(dict.fromkeys(list(extra_selectors) + (provider[2] if provider else []) + SELECTORS))
    found = []
    for sel in selectors:
        for rec in txt_soft(f"{sel}._domainkey.{domain}"):
            if "p=" in rec:
                key = tags(rec).get("p", "")
                bits = "revoked" if not key else ("2048-bit+" if len(key) > 300 else "1024-bit")
                found.append(f"{sel} ({bits})")
                break
    if found and parked and all("revoked" in f for f in found):
        c["DKIM"] = ("ok", "DKIM keys are revoked (p=) - correct for a domain that sends no mail.")
    elif found and all("revoked" in f for f in found):
        c["DKIM"] = ("warn", "Only revoked keys (empty p=) at: " + ", ".join(found) + ". A revoked selector can't sign mail; "
                             "check the selector your mail actually uses (the s= value in a sent email's DKIM-Signature header).")
    elif found:
        if any("revoked" not in f for f in found):  # e.g. Hostinger's standby selectors next to the active one
            found = [f.replace("(revoked)", "(empty key, unused)") for f in found]
        weak = any("1024" in f for f in found)
        c["DKIM"] = ("warn" if weak else "ok", "Selectors found: " + ", ".join(found) + ("; upgrade 1024-bit keys to 2048-bit" if weak else ""))
    elif parked:
        c["DKIM"] = ("info", "No DKIM keys - expected for a domain that sends no mail.")
    elif provider and provider[2]:
        # The provider's default selector is missing: DKIM is probably off there, but a custom selector can't be ruled out.
        defaults = ", ".join(f"`{s}`" for s in provider[2])
        entered = f"No key at the selector you entered ({', '.join(f'`{s}`' for s in extra_selectors)}) or at " if extra_selectors \
            else "No key at "
        c["DKIM"] = ("warn", f"{entered}{provider[0]}'s default selector ({defaults}). Either DKIM isn't turned on in {provider[0]}, "
                             "or you use another selector: find it as `s=` in a sent email's DKIM-Signature header.")
        fixes.append(("DKIM", f"If DKIM isn't on yet: turn on DKIM signing in {provider[0]} and publish the record it gives you "
                              "(skip this if a custom selector already signs your mail)", "(record value comes from your provider's admin panel)"))
    else:
        # Selector names aren't public: not finding a key on common names is not proof that DKIM is off.
        res["dkim_unverified"] = True
        c["DKIM"] = ("unknown", ("No key at the selector you entered. " if extra_selectors else "Not verified: no key on 60+ common "
                     "selectors, but DKIM may still be on with a custom one. ") + "Enter your selector above (the `s=` value in a sent "
                     "email's DKIM-Signature header), or send a test email to see DKIM on a real message.")

    try:
        dmarc = [r for r in txt(f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    except DnsUnavailable:
        dmarc = None
    suggested_dmarc = "v=DMARC1; p=reject; adkim=s; aspf=s" if parked else \
        f"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}; adkim=r; aspf=r"
    if dmarc is None:
        c["DMARC"] = ("unknown", unknown)
    elif not dmarc:
        c["DMARC"] = ("fail", "No DMARC record - required by Gmail/Yahoo/Microsoft for bulk senders.")
        where = f"Add TXT at `_dmarc.{domain}`" + (" (blocks anyone spoofing this non-sending domain)" if parked
                                                   else " (start with p=none for 1-2 weeks if unsure, then quarantine)")
        fixes.append(("DMARC", where, suggested_dmarc))
    else:
        t = tags(dmarc[0])
        notes, status = [], "ok"
        policy = t.get("p", "").lower()
        if policy == "none":
            status = "warn"
            notes.append("p=none only monitors - spoofed mail is still delivered")
        if "rua" not in t and not (parked and policy == "reject"):
            status = "warn"
            notes.append("no rua= reporting address - you can't see who sends as you")
        # DMARCbis (RFC 9989, May 2026) removed pct: only 0 and 100 were ever applied consistently. t=y ("testing", like
        # pct=0) asks receivers to apply one step softer: reject as quarantine, quarantine as none.
        if t.get("t", "").lower() == "y":
            notes.append("t=y testing mode: receivers apply one step softer (reject as quarantine, quarantine as none)")
        elif t.get("pct", "100") != "100":
            status = "warn"
            notes.append(f"pct={t['pct']} was never applied reliably and is gone from the new DMARC standard (RFC 9989); "
                         "use t=y while testing instead")
        if t.get("pct") == "100":
            notes.append("pct=100 is no longer part of DMARC (RFC 9989) - harmless, safe to remove")
        c["DMARC"] = (status, f"`{dmarc[0]}`" + ("; " + "; ".join(notes) if notes else ""))
        if status != "ok":
            fixes.append(("DMARC", f"Update TXT at `_dmarc.{domain}`", suggested_dmarc))

    sts = [r for r in txt_soft(f"_mta-sts.{domain}") if r.lower().startswith("v=stsv1")]
    mode, sts_mx, cert_note = None, [], ""
    if sts:
        try:
            body = requests.get(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", timeout=8).text
            mode = next((ln.split(":", 1)[1].strip() for ln in body.splitlines() if ln.lower().startswith("mode:")), None)
            sts_mx = [ln.split(":", 1)[1].strip() for ln in body.splitlines() if ln.lower().startswith("mx:")]
            days = cert_days_left(f"mta-sts.{domain}")
            if days is not None and days < 14:  # Let's Encrypt renews at ~30 days left, so <14 means renewal is failing
                cert_note = f"; the policy host's certificate expires in {days} day(s) - check its auto-renewal"
        except requests.exceptions.SSLError:
            mode = ("policy host certificate invalid or expired - senders can't fetch your policy, so MTA-STS protection quietly "
                    "stops when their cached copy expires")
        except requests.RequestException:
            mode = "policy file unreachable"
    testing_note = " (reports only: senders don't enforce TLS yet; switch to enforce once TLS-RPT reports are clean)" \
        if mode == "testing" else ""
    c["MTA-STS"] = (("warn" if cert_note else "ok"), f"mode: {mode}{testing_note}{cert_note}") if sts and mode in ("enforce", "testing") else \
        ("info", "Not needed - the domain receives no mail") if parked and not sts else \
        ("warn", "Not set (optional; enforces TLS for mail sent to you)" if not sts else f"TXT present but {mode}")
    if mode in ("enforce", "testing") and sts_mx and mx_records:
        uncovered = [h for _, h in mx_records if not any(mx_pattern_match(p, h) for p in sts_mx)]
        if uncovered:  # senders that honour MTA-STS (Gmail, Microsoft…) refuse to deliver to an MX the policy doesn't list
            c["MTA-STS"] = ("fail" if mode == "enforce" else "warn",
                            f"mode: {mode}, but the policy's mx: lines don't cover {', '.join(uncovered)}"
                            + (" - mail from Gmail/Microsoft to those servers is refused" if mode == "enforce" else ""))
        elif any(h.endswith(".mail.protection.outlook.com") for _, h in mx_records):
            # Microsoft 365's new MX hosts are <tenant>.<region>-v1.mx.microsoft (new domains since July 2026, and domains that
            # turn on DNSSEC). An RFC 8461 wildcard covers ONE label, so "*.mx.microsoft" does not match them.
            if any(p.lower().strip() == "*.mx.microsoft" for p in sts_mx):
                c["MTA-STS"] = ("warn", f"mode: {mode}; the line `mx: *.mx.microsoft` does not match Microsoft's new MX hosts "
                                        "(e.g. contoso-com.o-v1.mx.microsoft) - an MTA-STS wildcard covers one label only")
            elif mode == "enforce" and not any(p.lower().rstrip(".").endswith(".mx.microsoft") for p in sts_mx):
                c["MTA-STS"] = ("ok", f"mode: {mode}. Before moving your MX to Microsoft's new mx.microsoft host (DNSSEC/DANE), "
                                      "switch to testing and add that exact host - `*.mx.microsoft` alone won't match it")
    tlsrpt = [r for r in txt_soft(f"_smtp._tls.{domain}") if r.lower().startswith("v=tlsrptv1")]
    c["TLS-RPT"] = ("ok", f"`{tlsrpt[0]}`") if tlsrpt else ("info", "Not needed - the domain receives no mail") if parked else \
        ("warn", "Not set (optional; reports TLS delivery failures)")
    bimi = [r for r in txt_soft(f"default._bimi.{domain}") if r.lower().startswith("v=bimi1")]
    c["BIMI"] = ("ok", f"`{bimi[0]}`") if bimi else ("info", "Not set (optional; shows your logo in Gmail/Yahoo; needs DMARC quarantine/reject)")
    # Not scored: they decide whether certificates (mail server, MTA-STS host, website) can be renewed, not mail auth.
    c["DNSSEC"], c["CAA"] = dnssec, caa

    # Unverifiable checks are left out of the score instead of counting as failures.
    weights = WEIGHTS
    factor = {"ok": 1, "info": 1, "warn": 0.5, "fail": 0}
    known = {k: w for k, w in weights.items() if c[k][0] != "unknown"}
    res["score"] = round(100 * sum(w * factor[c[k][0]] for k, w in known.items()) / max(sum(known.values()), 1))
    # An unverifiable DKIM selector is left out of the score but isn't a DNS failure: the report is still complete.
    res["complete"] = len(known) + bool(res.get("dkim_unverified")) == len(weights)
    return res


def report(res):
    icon = {"ok": "✅", "warn": "⚠️", "fail": "❌", "info": "ℹ️", "unknown": "❔"}
    c = res["checks"]
    bulk_ok = all(c[k][0] in ("ok", "warn") for k in ("SPF", "DKIM", "DMARC"))
    lines = [
        f"# Email deliverability audit — {res['domain']}",
        f"_Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC · Mail provider: {res['provider']} · Score: **{res['score']}/100**_",
        "",
        "| Check | Status | Details |",
        "|---|---|---|",
    ]
    lines += [f"| {k} | {icon[s]} | {d} |" for k, (s, d) in c.items()]
    lines += [
        "",
        "## Gmail / Yahoo / Microsoft bulk-sender requirements",
        f"- SPF, DKIM and DMARC in place: {'✅ yes' if bulk_ok else '❌ not yet'}",
        "- Also required (not visible in DNS): one-click unsubscribe (RFC 8058) for marketing mail, spam rate below 0.3% in Google Postmaster Tools, valid forward/reverse DNS on sending IPs.",
        "",
        "## Fixes",
    ]
    if not res["fixes"]:
        lines.append("No DNS changes needed. 🎉")
    for n, (area, where, value) in enumerate(res["fixes"], 1):
        lines += [f"{n}. **{area}** — {where}:", f"   ```", f"   {value}", f"   ```"]
    lines += ["", "_DNS changes can take up to 24-48 hours to propagate. Re-run the audit after changes to confirm._"]
    return "\n".join(lines) + "\n"


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Email authentication audit")
    parser.add_argument("domain")
    parser.add_argument("--selectors", default="", help="extra DKIM selectors, comma-separated")
    parser.add_argument("--out", help="write the Markdown report to this file")
    args = parser.parse_args()
    text = report(audit(args.domain, [s for s in args.selectors.split(",") if s]))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"report: {args.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
