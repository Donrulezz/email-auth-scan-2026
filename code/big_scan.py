"""Large email-infrastructure scan for the Early Warning Engine (public DNS + one HTTPS GET per MTA-STS domain).

    python -m research.big_scan <domains.txt> <out.jsonl> [--workers 16] [--limit N] [--resume]
                                [--qps 150] [--timeout 60] [--nameservers 127.0.0.1]

One domain per input line, one JSON object per domain out (written as each domain finishes; order = completion order,
"rank" = input line number). Re-run with --resume after a crash/stop: domains already in out.jsonl are skipped.

Per domain:
  mx            MX hosts (sorted by preference); mx_null for RFC 7505 "0 ."
  spf           first SPF record, spf_count, spf_lookups (RFC 7208 counting), spf_all, spf_voids,
  spf_includes  top-level include/redirect targets, and spf_tree: every target reached (nested too) as
                [target, status, depth, kind, cost] with status spf | nxdomain | nodata | nospf | multi | unknown |
                macro | invalid | loop, kind i(nclude)/r(edirect), cost = DNS lookups that term adds (itself + subtree)
  spf_reg       for NXDOMAIN targets: does their registrable domain exist in DNS ({reg: nxdomain|exists|unknown})
  dmarc         tags p, sp, pct, t, np, rua (report domains), dmarc_count
  sts           _mta-sts TXT {"id", "count"}; sts_policy = HTTPS fetch of https://mta-sts.<domain>/.well-known/mta-sts.txt:
                status, ctype, mode, mx, max_age, version, cert {not_after, issuer_cn, issuer_o, san_ok}, tls_error, err
  tlsrpt        _smtp._tls TXT present
"unknown" (DNS did not answer) stays distinct from missing (null / false), like services.email_audit.
Nothing is sent anywhere except DNS queries to the resolvers and the one GET of a public policy file.
"""
import argparse
import http.client
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone

import certifi
import dns.exception
import dns.name
import dns.resolver
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from tranco import registrable
from email_audit import DnsUnavailable, resolver as _audit_resolver, tags

SCHEMA = 1
UA = "mailpassed-research/1.0 (+https://mailpassed.com)"
SPF_RE = re.compile(r"^v=spf1(\s|$)", re.I)
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_TOPLABEL = re.compile(r"^(?=[a-z0-9-]*[a-z])[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def valid_name(name, allow_underscore=True):
    """Syntactically valid host/domain name (RFC 7208 domain-spec after macro expansion). Broken records such as
    'include:spf.example.jpinclude:other.net' (two TXT values run together) are syntax errors, not missing domains, and
    must never reach the NXDOMAIN / RDAP takeover check."""
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not _TOPLABEL.match(labels[-1]):
        return False
    return all(_LABEL.match(lbl) and (allow_underscore or "_" not in lbl) for lbl in labels[:-1])

# Same public resolvers + timeouts as services.email_audit, but our own Resolver: rotate across the three (spreads the
# load politely) and per-call lifetimes capped by the per-domain deadline.
RES = dns.resolver.Resolver(configure=False)
RES.nameservers = list(_audit_resolver.nameservers)
RES.timeout = _audit_resolver.timeout
RES.lifetime = 8
RES.rotate = True


class RateLimiter:
    """Global pacing: at most `rate` events per second across all threads."""

    def __init__(self, rate):
        self.interval = 1.0 / rate if rate > 0 else 0
        self.lock = threading.Lock()
        self.next = time.monotonic()

    def wait(self):
        if not self.interval:
            return
        with self.lock:
            now = time.monotonic()
            slot = max(self.next, now)
            self.next = slot + self.interval
        if slot > now:
            time.sleep(slot - now)


DNS_LIMIT = RateLimiter(150)
HTTP_LIMIT = RateLimiter(10)


class Deadline:
    def __init__(self, seconds):
        self.end = time.monotonic() + seconds
        self.hit = False

    def remaining(self):
        return self.end - time.monotonic()


def query(name, rtype, dl):
    """(status, records): status ok | nxdomain | nodata | invalid. Raises DnsUnavailable after 3 failed tries (timeout /
    SERVFAIL) or when the domain's deadline is spent: same rule as services.email_audit._resolve, plus NXDOMAIN vs
    NODATA, which the dangling-include check needs."""
    for _ in range(3):
        left = dl.remaining()
        if left <= 0.5:
            dl.hit = True
            raise DnsUnavailable(f"deadline {rtype} {name}")
        DNS_LIMIT.wait()
        try:
            ans = RES.resolve(name, rtype, lifetime=min(RES.lifetime, left), raise_on_no_answer=False)
            return ("ok", list(ans)) if ans.rrset is not None else ("nodata", [])
        except dns.resolver.NXDOMAIN:
            return "nxdomain", []
        except dns.resolver.NoAnswer:
            return "nodata", []
        except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            continue
        except (dns.name.NameTooLong, dns.name.LabelTooLong, dns.name.EmptyLabel, dns.name.BadEscape,
                dns.name.BadLabelType, ValueError, UnicodeError):
            return "invalid", []
        except dns.exception.DNSException:  # YXDOMAIN and other oddities: retry, then "unknown"
            continue
    raise DnsUnavailable(f"{rtype} {name}")


def txt_status(name, dl):
    st, recs = query(name, "TXT", dl)
    return st, ["".join(p.decode("utf-8", "replace") for p in r.strings) for r in recs]


# --- SPF tree ---------------------------------------------------------------------------------------------------------
_lock = threading.Lock()
_target_cache = {}   # include target -> (status, record or None)
_subtree_cache = {}  # include target -> (cost, voids, entries)
_reg_cache = {}      # registrable domain -> nxdomain | exists | unknown


def target_spf(target, dl):
    """(status, record) for an include/redirect target; cached for the whole run (providers repeat everywhere).
    DNS failures are not cached, so a later domain can still learn the real answer."""
    with _lock:
        hit = _target_cache.get(target)
    if hit:
        return hit
    if "%" in target:
        return "macro", None
    if not valid_name(target):  # syntax error: receivers return permerror for the whole record
        return "invalid", None
    try:
        st, recs = txt_status(target, dl)
    except DnsUnavailable:
        return "unknown", None
    if st != "ok":
        res = (st, None)  # nxdomain / nodata / invalid
    else:
        spf = [r for r in recs if SPF_RE.match(r)]
        res = ("spf", spf[0]) if len(spf) == 1 else ("multi", None) if spf else ("nospf", None)
    with _lock:
        _target_cache[target] = res
    return res


def _terms(record):
    return [t for t in record.split()[1:] if t]


def _has_all(terms):
    return any(re.fullmatch(r"[+\-~?]?all", t.lower()) for t in terms)


def walk(record, dl, stack=()):
    """(lookups, voids, entries, loop) for one SPF record, counting like a receiver (RFC 7208 4.6.4): include, a, mx,
    ptr, exists and redirect (redirect only when there is no `all`) each cost one, includes add their subtree."""
    terms = _terms(record)
    has_all = _has_all(terms)
    count = voids = 0
    entries, loop = [], False
    for raw in terms:
        term = raw.lower().lstrip("+-~?")
        if term.startswith("include:") or (term.startswith("redirect=") and not has_all):
            kind = "i" if term.startswith("include:") else "r"
            target = re.split("[:=]", term, maxsplit=1)[1].rstrip(".")
            c, v, sub, lp = subtree(target, dl, stack)
            count += 1 + c
            voids += v
            loop = loop or lp
            entries.append([target, sub[0][1], 0, kind, 1 + c])
            entries += sub[1:]  # nested entries already carry depth >= 1 relative to `target`
        elif re.match(r"(a|mx|ptr)([:/]|$)", term) or term.startswith("exists:"):
            count += 1
    return count, voids, entries, loop


def subtree(target, dl, stack):
    """(cost of the target's own record, void lookups, [[target, status, 0, kind, cost], nested...], loop?)."""
    if target in stack or len(stack) >= 12:
        return 0, 0, [[target, "loop", 0, "i", 0]], True
    with _lock:
        hit = _subtree_cache.get(target)
    if hit:
        return hit[0], hit[1], hit[2], False
    status, record = target_spf(target, dl)
    if status != "spf":
        void = 1 if status in ("nxdomain", "nodata") else 0
        return 0, void, [[target, status, 0, "i", 0]], False
    c, v, sub, loop = walk(record, dl, stack + (target,))
    res = (c, v, [[target, "spf", 0, "i", c]] + [[t, s, d + 1, k, cost] for t, s, d, k, cost in sub])
    if not loop and not any(e[1] == "unknown" for e in sub):
        with _lock:
            _subtree_cache[target] = res
    return res[0], res[1], res[2], loop


def reg_status(reg, dl):
    """Does a registrable domain exist in DNS at all? (NS query: NXDOMAIN = not delegated: unregistered, expired on
    hold, or a typo'd TLD. findings.py sorts these out with RDAP.)"""
    with _lock:
        hit = _reg_cache.get(reg)
    if hit:
        return hit
    try:
        st, _ = query(reg, "NS", dl)
        res = "nxdomain" if st == "nxdomain" else "invalid" if st == "invalid" else "exists"
    except DnsUnavailable:
        return "unknown"
    with _lock:
        _reg_cache[reg] = res
    return res


# --- MTA-STS policy fetch ---------------------------------------------------------------------------------------------
VERIFY_CTX = ssl.create_default_context(cafile=certifi.where())
NOVERIFY_CTX = ssl.create_default_context()
NOVERIFY_CTX.check_hostname = False
NOVERIFY_CTX.verify_mode = ssl.CERT_NONE


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a given IP with SNI/Host = the policy host (the IP comes from our public resolvers, not the OS)."""

    def __init__(self, host, ip, ctx, timeout):
        super().__init__(host, 443, timeout=timeout, context=ctx)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def cert_info(der, host):
    try:
        c = x509.load_der_x509_certificate(der)
    except ValueError:
        return {"parse_error": True}
    cn = c.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    org = c.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    try:
        sans = [s.lower() for s in c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                .value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        sans = []
    return {"not_after": c.not_valid_after_utc.isoformat(), "not_before": c.not_valid_before_utc.isoformat(),
            "issuer_cn": cn[0].value if cn else None, "issuer_o": org[0].value if org else None,
            "san_ok": any(mx_match(s, host) for s in sans)}


def mx_match(pattern, host):
    """RFC 8461 4.1 / RFC 6125: '*.example.com' matches 'mail.example.com', not 'example.com' or 'a.b.example.com'."""
    p, h = pattern.strip().lower().rstrip("."), host.strip().lower().rstrip(".")
    if p.startswith("*."):
        suffix = p[1:]
        return h.endswith(suffix) and len(h) > len(suffix) and "." not in h[: -len(suffix)]
    return p == h


def parse_policy(body):
    pol = {"mx": []}
    for line in body.splitlines():
        k, sep, v = line.partition(":")
        if not sep:
            continue
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            pol["mx"].append(v.lower())
        elif k in ("version", "mode") and k not in pol:
            pol[k] = v if k == "version" else v.lower()
        elif k == "max_age" and "max_age" not in pol:
            pol["max_age"] = int(v) if v.isdigit() else v
    return pol


def fetch_policy(domain, dl, budget=10.0, host=None):
    host = host or f"mta-sts.{domain}"
    out = {}
    try:
        st, recs = query(host, "A", dl)
        if st != "ok":
            st6, recs6 = query(host, "AAAA", dl)
            st, recs = (st6, recs6) if st6 == "ok" else (st, recs)
    except DnsUnavailable:
        out["err"] = "dns_unknown"
        return out
    ips = [r.to_text() for r in recs if hasattr(r, "address")]
    if not ips:
        out["err"] = f"dns_{st}"  # dns_nxdomain / dns_nodata: TXT says STS but there is no policy host
        return out
    HTTP_LIMIT.wait()
    end = time.monotonic() + budget
    for verify in (True, False):
        left = end - time.monotonic()
        if left <= 0:
            out["err"] = "timeout"
            break
        conn = _PinnedHTTPS(host, ips[0], VERIFY_CTX if verify else NOVERIFY_CTX, timeout=left)
        try:
            conn.connect()
            sock = conn.sock  # http.client drops conn.sock when the server answers "Connection: close"
            der = sock.getpeercert(binary_form=True)
            if der:
                out["cert"] = cert_info(der, host)
            sock.settimeout(max(end - time.monotonic(), 0.1))
            conn.request("GET", "/.well-known/mta-sts.txt", headers={"User-Agent": UA, "Accept": "text/plain"})
            resp = conn.getresponse()
            out["status"] = resp.status
            out["ctype"] = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
            if 300 <= resp.status < 400:
                out["redirect"] = True  # RFC 8461: senders MUST NOT follow redirects -> no valid policy
            sock.settimeout(max(end - time.monotonic(), 0.1))
            body = resp.read(65536).decode("utf-8", "replace")
            if resp.status == 200:
                out.update(parse_policy(body))
            out["verified"] = verify
            break
        except ssl.SSLCertVerificationError as exc:
            out["tls_error"] = (exc.verify_message or str(exc))[:120]
            out["tls_code"] = exc.verify_code
            continue  # second pass without verification: still learn the cert dates and the policy mode
        except ssl.SSLError as exc:
            out["tls_error"] = f"handshake: {exc.reason or type(exc).__name__}"[:120]
            break
        except (socket.timeout, TimeoutError):
            out["err"] = "timeout" if "status" not in out else "read_timeout"
            break
        except OSError as exc:
            out["err"] = f"connect: {exc.strerror or type(exc).__name__}"[:120]
            break
        except (http.client.HTTPException, ValueError) as exc:
            out["err"] = f"http: {type(exc).__name__}"
            break
        except Exception as exc:  # never lose the domain's DNS data over an odd policy host
            out["err"] = f"internal: {type(exc).__name__}"[:120]
            break
        finally:
            conn.close()
    return out


# --- one domain -------------------------------------------------------------------------------------------------------
def scan(domain, rank, timeout):
    dl = Deadline(timeout)
    t0 = time.monotonic()
    r = {"domain": domain, "rank": rank, "v": SCHEMA, "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}

    try:
        st, recs = query(domain, "MX", dl)
        if st == "nxdomain":
            r["nx"] = True  # the domain itself does not exist: nothing else to look at
            r["ms"] = int((time.monotonic() - t0) * 1000)
            return r
        hosts = [(rr.preference, str(rr.exchange).rstrip(".").lower()) for rr in recs]
        r["mx"] = [h for _, h in sorted(hosts) if h]
        r["mx_null"] = any(not h for _, h in hosts)
    except DnsUnavailable:
        r["mx"] = "unknown"

    try:
        _, recs = txt_status(domain, dl)
        spf = [t for t in recs if SPF_RE.match(t)]
        r["spf_count"] = len(spf)
        r["spf"] = spf[0] if spf else None
        if spf:
            terms = _terms(spf[0])
            r["spf_all"] = next((t.lower() for t in terms if re.fullmatch(r"[+\-~?]?all", t.lower())), None)
            lookups, voids, entries, loop = walk(spf[0], dl)
            r["spf_lookups"], r["spf_voids"] = lookups, voids
            r["spf_includes"] = [e[0] for e in entries if e[2] == 0]
            r["spf_tree"] = entries[:200]
            if loop:
                r["spf_loop"] = True
            regs = {}
            for t, s, *_ in entries:
                if s == "nxdomain":
                    reg = registrable(t)
                    if reg and valid_name(reg, allow_underscore=False) and reg not in regs:
                        regs[reg] = reg_status(reg, dl)
            if regs:
                r["spf_reg"] = regs
    except DnsUnavailable:
        r["spf"] = "unknown"

    try:
        _, recs = txt_status(f"_dmarc.{domain}", dl)
        dm = [t for t in recs if t.lower().replace(" ", "").startswith("v=dmarc1")]
        r["dmarc_count"] = len(dm)
        if dm:
            t = tags(dm[0])
            rua = [u.strip() for u in t.get("rua", "").split(",") if u.strip()]
            r["dmarc"] = {"p": t.get("p", "").lower() or None, "sp": t.get("sp", "").lower() or None,
                          "pct": t.get("pct"), "t": t.get("t", "").lower() or None, "np": t.get("np", "").lower() or None,
                          "rua": sorted({u.split("@", 1)[-1].split("!", 1)[0].lower() for u in rua if "@" in u})}
        else:
            r["dmarc"] = None
    except DnsUnavailable:
        r["dmarc"] = "unknown"

    try:
        _, recs = txt_status(f"_mta-sts.{domain}", dl)
        sts = [t for t in recs if t.lower().replace(" ", "").startswith("v=stsv1")]
        if sts:
            r["sts"] = {"id": tags(sts[0]).get("id"), "count": len(sts)}
            r["sts_policy"] = fetch_policy(domain, dl)
        else:
            r["sts"] = None
    except DnsUnavailable:
        r["sts"] = "unknown"

    try:
        _, recs = txt_status(f"_smtp._tls.{domain}", dl)
        r["tlsrpt"] = any(t.lower().replace(" ", "").startswith("v=tlsrptv1") for t in recs)
    except DnsUnavailable:
        r["tlsrpt"] = "unknown"

    if dl.hit:
        r["timeout"] = True
    r["ms"] = int((time.monotonic() - t0) * 1000)
    return r


# --- driver -----------------------------------------------------------------------------------------------------------
def already_done(path):
    """Domains with a complete record in out.jsonl (crashed lines and records with "error" are retried)."""
    done = set()
    if not os.path.exists(path):
        return done
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if "error" not in rec:
                done.add(rec.get("domain"))
    return done


def main():
    ap = argparse.ArgumentParser(description="Early Warning Engine: large DNS + MTA-STS scan")
    ap.add_argument("domains")
    ap.add_argument("out")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--limit", type=int, help="only the first N domains of the input file")
    ap.add_argument("--resume", action="store_true", help="skip domains already in out.jsonl and append")
    ap.add_argument("--qps", type=float, default=150, help="global DNS queries per second (default 150)")
    ap.add_argument("--https-rps", type=float, default=10, help="policy fetches per second (default 10)")
    ap.add_argument("--timeout", type=float, default=60, help="per-domain time budget in seconds (default 60)")
    ap.add_argument("--nameservers", help="comma-separated resolvers (default: 1.1.1.1, 8.8.8.8, 9.9.9.9)")
    a = ap.parse_args()

    global DNS_LIMIT, HTTP_LIMIT
    DNS_LIMIT, HTTP_LIMIT = RateLimiter(a.qps), RateLimiter(a.https_rps)
    if a.nameservers:
        RES.nameservers = [n.strip() for n in a.nameservers.split(",") if n.strip()]

    domains, seen = [], set()
    with open(a.domains, encoding="utf-8") as fh:
        for line in fh:
            d = line.strip().lower().rstrip(".")
            if d and not d.startswith("#") and d not in seen:
                seen.add(d)
                domains.append(d)
    ranked = list(enumerate(domains[: a.limit] if a.limit else domains, 1))

    if os.path.exists(a.out) and os.path.getsize(a.out) and not a.resume:
        sys.exit(f"{a.out} exists: pass --resume to continue it, or delete it to start over")
    done = already_done(a.out) if a.resume else set()
    todo = [(rank, d) for rank, d in ranked if d not in done]
    print(f"{len(ranked)} domains, {len(ranked) - len(todo)} already done, {len(todo)} to scan "
          f"({a.workers} workers, {a.qps:g} qps, resolvers {','.join(RES.nameservers)})", file=sys.stderr, flush=True)

    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    if a.resume and os.path.exists(a.out) and os.path.getsize(a.out):
        with open(a.out, "rb+") as fh:  # a crash can leave a half-written last line: start appends on a fresh line
            fh.seek(-1, os.SEEK_END)
            if fh.read(1) != b"\n":
                fh.write(b"\n")

    start, n, errors = time.monotonic(), 0, 0
    it = iter(todo)
    with open(a.out, "a", encoding="utf-8", newline="\n") as fh, ThreadPoolExecutor(a.workers) as pool:
        pending = {}

        def feed():
            while len(pending) < a.workers * 3:
                nxt = next(it, None)
                if nxt is None:
                    return
                pending[pool.submit(scan, nxt[1], nxt[0], a.timeout)] = nxt

        try:
            feed()
            while pending:
                finished, _ = wait(list(pending), return_when=FIRST_COMPLETED)
                for f in finished:
                    rank, dom = pending.pop(f)
                    try:
                        rec = f.result()
                    except Exception as exc:  # one odd domain must not stop a 100k scan
                        rec = {"domain": dom, "rank": rank, "v": SCHEMA, "error": f"{type(exc).__name__}: {exc}"[:200]}
                        errors += 1
                    fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
                    n += 1
                    if n % 50 == 0:
                        fh.flush()
                    if n % 500 == 0 or n == len(todo):
                        el = time.monotonic() - start
                        rate = n / el * 60
                        eta = (len(todo) - n) / max(n / el, 1e-9) / 60
                        print(f"{n}/{len(todo)}  {rate:.0f}/min  errors {errors}  eta {eta:.0f} min",
                              file=sys.stderr, flush=True)
                feed()
        except KeyboardInterrupt:
            print("stopping: finished lines are saved; re-run with --resume", file=sys.stderr)
            for f in pending:
                f.cancel()
            raise
    el = time.monotonic() - start
    print(f"done: {n} domains in {el / 60:.1f} min ({n / max(el, 1e-9) * 60:.0f}/min), {errors} errors",
          file=sys.stderr)


if __name__ == "__main__":
    main()
