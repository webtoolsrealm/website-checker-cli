"""
Website Checker CLI by Web Tools Realm
Check website status, redirects, SSL, HTTP headers, DNS, Gzip and open ports
from your terminal or a GitHub Actions workflow.

Every result links to the matching free online tool at https://webtoolsrealm.com
"""

import argparse
import json
import os
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from . import __version__

SITE = "https://webtoolsrealm.com"
TOOLS = {
    "status": ("Website Status Checker", "/tool/website-status-checker"),
    "redirects": ("Redirect Checker", "/tool/redirect-checker"),
    "headers": ("HTTP Headers Parser", "/tool/http-headers-parser"),
    "ssl": ("SSL Checker", "/tool/ssl-checker"),
    "gzip": ("Gzip Test", "/tool/gzip-test"),
    "dns": ("DNS Lookup", "/tool/dns-lookup"),
    "ports": ("Open Port Checker", "/tool/open-port-checker"),
}
UA = f"WebToolsRealm-CLI/{__version__} (+{SITE})"
COMMON_PORTS = {21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
                143: "IMAP", 443: "HTTPS", 465: "SMTPS", 587: "Submission", 993: "IMAPS",
                995: "POP3S", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
                8080: "HTTP-alt", 8443: "HTTPS-alt"}

# ---------- output helpers ----------

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else str(text)


def ok(t): return c(t, "32")
def bad(t): return c(t, "31")
def warn(t): return c(t, "33")
def dim(t): return c(t, "2")
def bold(t): return c(t, "1")


def tool_link(key):
    name, path = TOOLS[key]
    return f"{SITE}{path}"


def footer(key):
    name, _ = TOOLS[key]
    print(dim("\n  ─────────────────────────────────────────────"))
    print(f"  🔎 Visual report & more checks: {bold(name)}")
    print(f"     {c(tool_link(key), '36')}")
    print(dim("     Free online tools, no signup, at webtoolsrealm.com\n"))


def as_url(target):
    return target if target.startswith(("http://", "https://")) else "https://" + target


def as_host(target):
    return urlparse(as_url(target)).hostname or target


# ---------- checks (return plain dicts so they work for CLI, JSON and Actions) ----------

def check_status(url, timeout=15):
    url = as_url(url)
    start = time.perf_counter()
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=timeout, allow_redirects=True)
        ms = round((time.perf_counter() - start) * 1000)
        return {"url": url, "up": r.status_code < 400, "status": r.status_code,
                "final_url": r.url, "time_ms": ms, "error": None}
    except requests.RequestException as e:
        return {"url": url, "up": False, "status": None, "final_url": None,
                "time_ms": None, "error": e.__class__.__name__}


def check_redirects(url, timeout=15, max_hops=15):
    url = as_url(url)
    chain, seen = [], set()
    current = url
    for _ in range(max_hops):
        if current in seen:
            return {"url": url, "chain": chain, "loop": True, "error": None}
        seen.add(current)
        try:
            r = requests.get(current, headers={"User-Agent": UA}, timeout=timeout,
                             allow_redirects=False)
        except requests.RequestException as e:
            return {"url": url, "chain": chain, "loop": False, "error": e.__class__.__name__}
        chain.append({"url": current, "status": r.status_code})
        loc = r.headers.get("Location")
        if r.status_code in (301, 302, 303, 307, 308) and loc:
            current = requests.compat.urljoin(current, loc)
        else:
            break
    return {"url": url, "chain": chain, "loop": False, "error": None}


def check_headers(url, timeout=15):
    url = as_url(url)
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=timeout)
    except requests.RequestException as e:
        return {"url": url, "headers": {}, "missing_security": [], "error": e.__class__.__name__}
    sec = ["Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
           "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"]
    missing = [h for h in sec if h not in r.headers]
    return {"url": url, "status": r.status_code, "headers": dict(r.headers),
            "missing_security": missing, "error": None}


def check_ssl(host, port=443, timeout=10):
    host = as_host(host)
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
                proto = s.version()
        expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        subject = dict(x[0] for x in cert.get("subject", ()))
        sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        return {"host": host, "valid": True, "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
                "subject": subject.get("commonName", ""), "expires": expires.date().isoformat(),
                "days_left": (expires - datetime.now(timezone.utc)).days,
                "protocol": proto, "san": sans, "error": None}
    except ssl.SSLCertVerificationError as e:
        return {"host": host, "valid": False, "error": f"Certificate invalid: {e.verify_message}"}
    except (OSError, ssl.SSLError) as e:
        return {"host": host, "valid": False, "error": f"{e.__class__.__name__}: {e}"}


def check_gzip(url, timeout=15):
    url = as_url(url)
    try:
        r = requests.get(url, headers={"User-Agent": UA, "Accept-Encoding": "gzip, deflate, br"},
                         timeout=timeout, stream=True)
        raw = r.raw.read(decode_content=False)
        enc = r.headers.get("Content-Encoding", "")
        try:
            plain = len(requests.get(url, headers={"User-Agent": UA, "Accept-Encoding": "identity"},
                                     timeout=timeout).content)
        except requests.RequestException:
            plain = None
        saving = round((1 - len(raw) / plain) * 100, 1) if plain and enc else 0
        return {"url": url, "compressed": bool(enc), "encoding": enc or "none",
                "transfer_bytes": len(raw), "original_bytes": plain, "saving_pct": saving, "error": None}
    except requests.RequestException as e:
        return {"url": url, "compressed": False, "error": e.__class__.__name__}


def check_dns(domain, types=("A", "AAAA", "CNAME", "MX", "NS", "TXT")):
    domain = as_host(domain)
    try:
        import dns.resolver
    except ImportError:
        try:
            return {"domain": domain, "records": {"A": sorted({i[4][0] for i in socket.getaddrinfo(domain, None, socket.AF_INET)})},
                    "error": None, "note": "Install dnspython for all record types"}
        except OSError as e:
            return {"domain": domain, "records": {}, "error": str(e)}
    records = {}
    for t in types:
        try:
            ans = dns.resolver.resolve(domain, t, lifetime=8)
            records[t] = sorted(r.to_text() for r in ans)
        except Exception:
            continue
    return {"domain": domain, "records": records, "error": None if records else "No records found"}


def check_ports(host, ports=None, timeout=1.5):
    host = as_host(host)
    ports = ports or list(COMMON_PORTS)

    def probe(p):
        try:
            with socket.create_connection((host, p), timeout=timeout):
                return p, True
        except OSError:
            return p, False

    with ThreadPoolExecutor(max_workers=20) as ex:
        res = dict(ex.map(probe, ports))
    return {"host": host, "open": [p for p in ports if res[p]], "closed": [p for p in ports if not res[p]]}


# ---------- printers ----------

def print_status(results):
    print(bold("\n  Website Status\n"))
    for r in results:
        if r["up"]:
            print(f"  {ok('● UP  ')} {r['url']}  {dim(str(r['status']))}  {r['time_ms']} ms")
        else:
            why = r["status"] or r["error"]
            print(f"  {bad('● DOWN')} {r['url']}  {bad(why)}")


def print_redirects(r):
    print(bold(f"\n  Redirect chain for {r['url']}\n"))
    for i, hop in enumerate(r["chain"]):
        s = hop["status"]
        col = ok if s < 300 else warn if s < 400 else bad
        print(f"  {i}. {col(s)}  {hop['url']}")
    hops = max(len(r["chain"]) - 1, 0)
    if r["loop"]:
        print(bad("\n  ✗ Redirect loop detected"))
    elif r["error"]:
        print(bad(f"\n  ✗ {r['error']}"))
    else:
        print(f"\n  {hops} redirect(s). " + (warn("Tip: chains of 2+ hops waste crawl budget.") if hops > 1 else ok("Looks good.")))


def print_headers(r):
    if r["error"]:
        print(bad(f"\n  ✗ {r['error']}"))
        return
    print(bold(f"\n  HTTP headers for {r['url']}  ({r['status']})\n"))
    w = max(len(k) for k in r["headers"]) if r["headers"] else 0
    for k, v in r["headers"].items():
        print(f"  {c(k.ljust(w), '36')}  {v}")
    if r["missing_security"]:
        print(warn("\n  Missing security headers:"))
        for h in r["missing_security"]:
            print(f"   - {h}")
    else:
        print(ok("\n  ✓ All common security headers present"))


def print_ssl(r):
    if not r["valid"]:
        print(bad(f"\n  ✗ SSL problem on {r['host']}: {r['error']}"))
        return
    d = r["days_left"]
    col = ok if d > 30 else warn if d > 7 else bad
    print(bold(f"\n  SSL certificate for {r['host']}\n"))
    print(f"  Status     {ok('✓ Valid')}")
    print(f"  Issued to  {r['subject']}")
    print(f"  Issuer     {r['issuer']}")
    print(f"  Expires    {r['expires']}  ({col(str(d) + ' days left')})")
    print(f"  Protocol   {r['protocol']}")
    if r["san"]:
        print(f"  Covers     {', '.join(r['san'][:6])}{' …' if len(r['san']) > 6 else ''}")


def print_gzip(r):
    if r.get("error"):
        print(bad(f"\n  ✗ {r['error']}"))
        return
    print(bold(f"\n  Compression for {r['url']}\n"))
    if r["compressed"]:
        print(f"  {ok('✓ Compressed')} with {r['encoding']}")
        if r["original_bytes"]:
            print(f"  {r['original_bytes']:,} bytes → {r['transfer_bytes']:,} bytes  ({ok(str(r['saving_pct']) + '% smaller')})")
    else:
        print(f"  {bad('✗ Not compressed')}  ({r['transfer_bytes']:,} bytes sent)")
        print(warn("  Enable Gzip or Brotli on your server to speed up page loads."))


def print_dns(r):
    if r["error"] and not r["records"]:
        print(bad(f"\n  ✗ {r['error']}"))
        return
    print(bold(f"\n  DNS records for {r['domain']}\n"))
    for t, vals in r["records"].items():
        for v in vals:
            print(f"  {c(t.ljust(5), '36')}  {v}")
    if r.get("note"):
        print(dim(f"\n  {r['note']}"))


def print_ports(r):
    print(bold(f"\n  Common ports on {r['host']}\n"))
    for p in r["open"]:
        print(f"  {ok('OPEN  ')} {str(p).ljust(5)} {COMMON_PORTS.get(p, '')}")
    print(dim(f"\n  {len(r['closed'])} other port(s) closed or filtered"))


# ---------- health check (used by the GitHub Action) ----------

def health_check(urls, ssl_warn_days=14):
    rows = []
    for u in urls:
        st = check_status(u)
        rd = check_redirects(u)
        sl = check_ssl(u) if as_url(u).startswith("https") else {"valid": None}
        gz = check_gzip(u)
        problems = []
        if not st["up"]:
            problems.append(f"Site down ({st['status'] or st['error']})")
        if rd["loop"]:
            problems.append("Redirect loop")
        elif len(rd["chain"]) > 2:
            problems.append(f"{len(rd['chain']) - 1} redirect hops")
        if sl.get("valid") is False:
            problems.append("SSL invalid")
        elif sl.get("days_left") is not None and sl["days_left"] < ssl_warn_days:
            problems.append(f"SSL expires in {sl['days_left']} days")
        if st["up"] and not gz.get("compressed"):
            problems.append("No Gzip/Brotli compression")
        rows.append({"url": as_url(u), "status": st, "redirects": rd, "ssl": sl, "gzip": gz, "problems": problems})
    return rows


def health_markdown(rows):
    out = ["## 🩺 Website Health Check", "",
           "| Site | Status | Response | SSL | Redirects | Compression | Result |",
           "|---|---|---|---|---|---|---|"]
    for r in rows:
        st, sl, gz, rd = r["status"], r["ssl"], r["gzip"], r["redirects"]
        out.append("| {} | {} | {} | {} | {} | {} | {} |".format(
            r["url"],
            f"✅ {st['status']}" if st["up"] else f"❌ {st['status'] or st['error']}",
            f"{st['time_ms']} ms" if st["time_ms"] else "-",
            "-" if sl.get("valid") is None else (f"✅ {sl['days_left']}d left" if sl["valid"] else "❌ invalid"),
            max(len(rd["chain"]) - 1, 0),
            gz.get("encoding", "-") if gz.get("compressed") else "⚠️ none",
            "✅ Healthy" if not r["problems"] else "⚠️ " + "; ".join(r["problems"]),
        ))
    out += ["", "### Dig deeper with free online tools", ""]
    for k in ("status", "ssl", "redirects", "headers", "gzip", "dns"):
        out.append(f"- [{TOOLS[k][0]}]({tool_link(k)})")
    out += ["", f"<sub>Powered by [Web Tools Realm]({SITE}): free website & network diagnostic tools.</sub>"]
    return "\n".join(out)


def print_health(rows):
    print(bold("\n  Website Health Check\n"))
    for r in rows:
        if r["problems"]:
            print(f"  {warn('⚠')}  {r['url']}")
            for p in r["problems"]:
                print(f"      - {p}")
        else:
            st = r["status"]
            print(f"  {ok('✓')}  {r['url']}  {dim(str(st['status']) + ' · ' + str(st['time_ms']) + ' ms')}")
    print(dim("\n  ─────────────────────────────────────────────"))
    print(f"  🔎 Free online versions of every check: {c(SITE, '36')}\n")


# ---------- CLI ----------

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="wtr",
        description="Website checker CLI: status, redirects, SSL, headers, DNS, gzip and ports. "
                    f"Free online versions at {SITE}")
    p.add_argument("--version", action="version", version=f"wtr {__version__}")
    p.add_argument("--json", action="store_true", help="Output raw JSON")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("status", help="Is the website up? Status code and response time")
    s.add_argument("urls", nargs="+")
    s = sub.add_parser("redirects", help="Trace the full redirect chain")
    s.add_argument("url")
    s = sub.add_parser("headers", help="Show HTTP response headers and missing security headers")
    s.add_argument("url")
    s = sub.add_parser("ssl", help="SSL certificate validity, issuer and expiry")
    s.add_argument("domain")
    s = sub.add_parser("gzip", help="Test Gzip / Brotli compression")
    s.add_argument("url")
    s = sub.add_parser("dns", help="Look up A, AAAA, CNAME, MX, NS and TXT records")
    s.add_argument("domain")
    s.add_argument("-t", "--type", nargs="+", help="Record types, e.g. -t MX TXT")
    s = sub.add_parser("ports", help="Check common open ports")
    s.add_argument("host")
    s.add_argument("-p", "--ports", nargs="+", type=int, help="Ports to check")
    s = sub.add_parser("check", help="Full health check: status, redirects, SSL and compression")
    s.add_argument("urls", nargs="+")
    s.add_argument("--ssl-warn-days", type=int, default=14)
    s.add_argument("--markdown", help="Also write a Markdown report to this file")
    s.add_argument("--fail", action="store_true", help="Exit with code 1 if any problem is found")

    a = p.parse_args(argv)

    if a.cmd == "status":
        with ThreadPoolExecutor(max_workers=8) as ex:
            res = list(ex.map(check_status, a.urls))
        if a.json: return print(json.dumps(res, indent=2))
        print_status(res); footer("status")
        return 0 if all(r["up"] for r in res) else 1

    if a.cmd == "redirects":
        res = check_redirects(a.url)
        if a.json: return print(json.dumps(res, indent=2))
        print_redirects(res); footer("redirects")
    elif a.cmd == "headers":
        res = check_headers(a.url)
        if a.json: return print(json.dumps(res, indent=2))
        print_headers(res); footer("headers")
    elif a.cmd == "ssl":
        res = check_ssl(a.domain)
        if a.json: return print(json.dumps(res, indent=2))
        print_ssl(res); footer("ssl")
        return 0 if res["valid"] else 1
    elif a.cmd == "gzip":
        res = check_gzip(a.url)
        if a.json: return print(json.dumps(res, indent=2))
        print_gzip(res); footer("gzip")
    elif a.cmd == "dns":
        res = check_dns(a.domain, a.type or ("A", "AAAA", "CNAME", "MX", "NS", "TXT"))
        if a.json: return print(json.dumps(res, indent=2))
        print_dns(res); footer("dns")
    elif a.cmd == "ports":
        res = check_ports(a.host, a.ports)
        if a.json: return print(json.dumps(res, indent=2))
        print_ports(res); footer("ports")
    elif a.cmd == "check":
        rows = health_check(a.urls, a.ssl_warn_days)
        md = health_markdown(rows)
        if a.markdown:
            with open(a.markdown, "a", encoding="utf-8") as f:
                f.write(md + "\n")
        if a.json:
            print(json.dumps(rows, indent=2, default=str))
        else:
            print_health(rows)
        if a.fail and any(r["problems"] for r in rows):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
