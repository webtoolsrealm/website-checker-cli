<div align="center">

# 🩺 Website Checker CLI

**Check website status, SSL, redirects, HTTP headers, DNS, Gzip and open ports from your terminal or GitHub Actions.**

[![Online Tools](https://img.shields.io/badge/Try_it_online-webtoolsrealm.com-2ea44f?style=for-the-badge)](https://webtoolsrealm.com)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Website_Health_Check-blue?style=for-the-badge&logo=github)](https://github.com/marketplace/actions/website-health-check-by-web-tools-realm)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)
[![Website Health Check](https://github.com/webtoolsrealm/website-checker-cli/actions/workflows/website-health.yml/badge.svg)](https://github.com/webtoolsrealm/website-checker-cli/actions/workflows/website-health.yml)

📖 **Also from us:** [Free SEO Plugin for Claude Code](https://webtoolsrealm.com/blog/free-seo-plugin-for-claude-code)

**Don't want to install anything?** Every check below has a free online version at **[webtoolsrealm.com](https://webtoolsrealm.com)**. No signup needed.

</div>

---

## ⚡ Quick start

```bash
pip install git+https://github.com/webtoolsrealm/website-checker-cli.git

wtr check example.com
```

```
  Website Health Check

  ✓  https://example.com  200 · 182 ms

  🔎 Free online versions of every check: https://webtoolsrealm.com
```

## 🧰 Commands

| Command | What it does | Online version |
|---|---|---|
| `wtr status <urls...>` | Up or down, status code, response time | [Website Status Checker](https://webtoolsrealm.com/tool/website-status-checker) |
| `wtr redirects <url>` | Full redirect chain, hop count, loop detection | [Redirect Checker](https://webtoolsrealm.com/tool/redirect-checker) |
| `wtr ssl <domain>` | Certificate validity, issuer, days to expiry, TLS version | [SSL Checker](https://webtoolsrealm.com/tool/ssl-checker) |
| `wtr headers <url>` | All response headers plus missing security headers | [HTTP Headers Parser](https://webtoolsrealm.com/tool/http-headers-parser) |
| `wtr dns <domain>` | A, AAAA, CNAME, MX, NS and TXT records | [DNS Lookup](https://webtoolsrealm.com/tool/dns-lookup) |
| `wtr gzip <url>` | Gzip or Brotli compression and size saved | [Gzip Test](https://webtoolsrealm.com/tool/gzip-test) |
| `wtr ports <host>` | Common open ports (SSH, HTTP, MySQL…) | [Open Port Checker](https://webtoolsrealm.com/tool/open-port-checker) |
| `wtr check <urls...>` | All-in-one health check (status, SSL, redirects, compression) | [All tools](https://webtoolsrealm.com) |

Add `--json` to any command for machine-readable output:

```bash
wtr --json ssl github.com
wtr dns example.com -t MX TXT
wtr ports myserver.com -p 22 80 443 3306
```

## 🤖 Use it as a GitHub Action

Get alerts when your site goes down, your SSL certificate is about to expire, or a redirect loop appears. Add this file to any repo as `.github/workflows/website-health.yml`:

```yaml
name: Website Health Check
on:
  schedule:
    - cron: "0 */6 * * *"   # every 6 hours
  workflow_dispatch:

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: webtoolsrealm/website-checker-cli@v1
        with:
          urls: "https://yoursite.com https://shop.yoursite.com"
          ssl-warn-days: "14"
          fail-on-problem: "true"
```

GitHub emails you when the run fails, and each run shows a report table in the job summary:

| Site | Status | Response | SSL | Redirects | Compression | Result |
|---|---|---|---|---|---|---|
| https://yoursite.com | ✅ 200 | 182 ms | ✅ 76d left | 0 | br | ✅ Healthy |

| Input | Default | Description |
|---|---|---|
| `urls` | required | Space-separated URLs |
| `ssl-warn-days` | `14` | Warn when SSL expires within N days |
| `fail-on-problem` | `true` | Fail the workflow on any problem |

## 🌐 Prefer a browser?

This CLI is the command-line companion to **[Web Tools Realm](https://webtoolsrealm.com)**, a free collection of website and network diagnostic tools:

- [What Is My IP Address](https://webtoolsrealm.com/tool/whats-my-ip)
- [Domain WHOIS Lookup](https://webtoolsrealm.com/tool/domain-whois)
- [IP Information Lookup](https://webtoolsrealm.com/tool/ip-information)
- [Ping Test](https://webtoolsrealm.com/tool/ping)
- [URL Unshortener](https://webtoolsrealm.com/tool/url-unshortener)
- [HTTP Status Code Checker](https://webtoolsrealm.com/tool/http-status-code-checker)
- [URL Encoder](https://webtoolsrealm.com/tool/url-encoder) / [Decoder](https://webtoolsrealm.com/tool/url-decoder)

📚 Guides on redirects, DNS errors and more on the [Web Tools Realm blog](https://webtoolsrealm.com/blog).

## 🔗 Related

- [seo-toolkit](https://github.com/webtoolsrealm/seo-toolkit): SEO audits, redirect maps, schema and content briefs as Claude Code slash commands
- [claude-code-seo](https://github.com/webtoolsrealm/claude-code-seo): the extended Claude Code SEO plugin with bundled Python checkers and an automatic on-page SEO hook

## 🤝 Contributing

Bug reports, ideas and pull requests are welcome. If this saved you time, **give it a ⭐**. That helps other developers find it.

## License

MIT © [Web Tools Realm](https://webtoolsrealm.com)
