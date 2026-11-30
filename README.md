# GrubPorts

An async port scanner for websites that tells you not just *what is open*, but *what that means*.
Single Python file, **standard library only**, **no root required**.

![GrubPorts scan](docs/img/scan.png)

> **Use responsibly.** Only scan systems you own or have explicit permission to test.

## Install

```bash
git clone https://github.com/grubdeal/GrubPorts.git
cd GrubPorts
python3 grubports.py example.com
```

That's it - there is nothing to install. It needs Python 3.9+ and nothing else.

Optionally, install the `grubports` command (still no dependencies):

```bash
pip install .            # from inside the cloned directory
grubports example.com
```

## Try it safely in 30 seconds

The repo ships a demo that starts a few deliberately sloppy *fake* services on `127.0.0.1`
(an SSH banner, a Redis with no password, an Apache shop with hidden pages and a leaked `/.env`, an HTTPS server with a self-signed certificate).

```bash
# terminal 1
python3 examples/demo_servers.py

# terminal 2
python3 grubports.py 127.0.0.1 -p 22,2222,6379,8080,8443,9999 --web-checks

# ...and hunt for hidden pages on the demo shop
python3 grubports.py 127.0.0.1 -p 8080 --discover
```

These produce exactly the output in the screenshots.

## Example commands

```bash
# Scan the 140 most common ports (default)
python3 grubports.py example.com

# A full URL works too - host and port are extracted for you
python3 grubports.py https://example.com:8443

# Pick a preset: top (default) | web | db | 1024 | all
python3 grubports.py example.com --preset web
python3 grubports.py example.com --preset db
python3 grubports.py example.com --preset all -c 1000   # all 65535 ports

# Or pick ports yourself
python3 grubports.py example.com -p 22,80,443,8000-8100

# Scan a raw IP (e.g. the real origin server behind a CDN)
python3 grubports.py 203.0.113.10 -p 1-1024

# Also check for exposed /.git, /.env, /server-status, /phpinfo.php, /.DS_Store
python3 grubports.py example.com --web-checks

# Find hidden pages (see "Hidden page discovery" below)
python3 grubports.py example.com --discover
python3 grubports.py example.com --preset web --discover --discover-depth 3 --wordlist my-paths.txt
python3 grubports.py example.com --discover --no-wordlist     # only follow links, no guessing

# Fast "is it open?" check without service detection
python3 grubports.py example.com --no-detect

# Save reports
python3 grubports.py example.com --json scan.json --html report.html

# Include IPv6 addresses and scan up to 8 IPs of a round-robin domain
python3 grubports.py example.com --ipv6 --max-ips 8
```

### Hidden page discovery

`--discover` looks for pages that exist but are not linked from the visible site, and reports where each link was found.
For every open web port it:

1. reads `robots.txt` (the `Disallow:` entries are pages the owner did not want indexed) and the sitemaps;
2. crawls the site from the home page (same origin only, `--discover-depth` clicks deep, up to `--discover-max-pages` pages);
3. extracts links the browser never shows: elements hidden with `hidden` / `display:none` / `visibility:hidden`,
   `data-href` style attributes, paths mentioned in **HTML comments**, and endpoints inside inline and linked **JavaScript** files;
4. probes ~125 common paths (admin panels, backups, `.git`, configs, debug and API-doc endpoints) plus your own `--wordlist`.

Each page that answers (200, redirects, and also 401/403/405, which prove the page exists) is listed with its status, size, title
and **source** (`robots`, `comment`, `hidden-element`, `js`, `data-attr`, `wordlist`, `hidden-chain`). Pages that are reachable
through ordinary visible links are counted as *linked*, not hidden.

![GrubPorts hidden page discovery](docs/img/discover.png)

False positives are the main enemy of path guessing, so GrubPorts is careful:

- It first requests random non-existent paths to learn how the site says "not found". Sites that answer `200` (or redirect to the
  login page) for everything, such as single-page apps, are recognised and their catch-all responses are discarded.
- Files that have a recognisable format are verified by content: a `.git/config` must contain `[core]`, a `.sql` file must look like a dump,
  a `.zip` must start with the zip signature, and so on.

Hidden pages that look sensitive also become findings (backups, VCS metadata and config files are HIGH, debug endpoints MEDIUM,
admin / staging / API-doc pages LOW), and new hidden pages show up in `--diff`.

It sends plain `GET` requests only (roughly 130-300 per web port, 8 at a time by default; tune with `--discover-concurrency`).
Do not run it against sites you are not allowed to test.

### Compare scans and monitor for changes

```bash
# Day 1: save a baseline
python3 grubports.py example.com --json baseline.json

# Later: what changed since then?
python3 grubports.py example.com --diff baseline.json

# Or rescan every 5 minutes and ring the bell on changes
python3 grubports.py example.com --watch 300 --diff baseline.json
```

![GrubPorts diff](docs/img/diff.png)

### Use it in CI or cron

```bash
# Exit code 3 if any finding is HIGH or CRITICAL
python3 grubports.py example.com --fail-on high

# Nightly cron: alert (exit code 2) when something new opens, then refresh the baseline
python3 grubports.py example.com --diff /var/lib/grubports/last.json --json /var/lib/grubports/last.json
```

GitHub Actions example:

```yaml
- name: Check exposed ports
  run: |
    git clone https://github.com/grubdeal/GrubPorts.git
    python3 GrubPorts/grubports.py ${{ vars.SITE }} --fail-on high --html report.html
- uses: actions/upload-artifact@v4
  if: always()
  with: { name: port-report, path: report.html }
```

### HTML report

`--html report.html` writes a single self-contained file (light and dark theme, works offline):

<p align="center"><img src="docs/img/html-report.png" alt="GrubPorts HTML report" width="640"></p>

## What makes it different from Nmap

| Feature | What it does |
|---|---|
| **Adaptive timeout** | Tunes the timeout to the target's RTT (3 x p90) and rechecks ports that timed out with the full timeout. If nearly everything is filtered, it skips the pointless recheck. |
| **Adaptive speed** | Raises the OS file-descriptor limit, ramps concurrency up in steps and halves it when the OS runs out of resources. |
| **Services identified by response, not port number** | Reads banners, sends safe probes (HTTP, `PING` for Redis, `version` for memcached, SSLRequest for PostgreSQL) and tries TLS on non-standard ports. Redis on port 2222? It will still find it. |
| **TLS inspection** | Version, cipher, certificate expiry, self-signed / hostname mismatch, and whether legacy TLS 1.0/1.1 is still accepted. |
| **Dangerous-service detection** | Flags Redis/memcached without a password, open Docker API, Elasticsearch, etcd, databases, RDP, SMB... each with an explanation and a fix. |
| **CDN/WAF detector** | Recognises Cloudflare, CloudFront, Fastly, Akamai and others, and warns that the ports you see belong to the CDN edge - not your server. |
| **Firewall profile** | Tells DROP (stealth) from RST (no firewall) from mixed rule-based filtering. |
| **Exposure grade A-F** | One number and letter for reports and before/after comparisons. |
| **`--diff` / `--watch`** | What opened, what closed, what changed version or certificate, which findings are new. |
| **`--fail-on`** | CI-friendly exit codes. |
| **Hidden page discovery** | `--discover` crawls links, `robots.txt`, sitemaps, HTML comments, hidden elements and JavaScript, then probes common paths - with soft-404 detection so catch-all sites don't drown you in false positives. |
| **`--web-checks`** | Safe GET-only checks for leaked `.git`, `.env`, etc. - verified by content, so single-page apps that answer 200 to everything don't cause false positives. |
| **Reports** | Colour terminal output, JSON, self-contained HTML. |

Deliberately **not** included: UDP, raw-socket SYN scans, OS fingerprinting, CIDR ranges.
It is built for one site / host at a time and runs without administrator rights.

## Options

```
target                  domain, URL or IP (example.com, https://example.com:8443, 203.0.113.10)
-p, --ports             ports: 22,80,8000-8100 (overrides --preset)
--preset                top (default) | web | db | 1024 | all
-c, --concurrency       max simultaneous connections (default 500)
-t, --timeout           max connect timeout in seconds (default 1.5)
--ipv6                  also scan IPv6 addresses
--max-ips N             how many of the target's IPs to scan (default 4)
--no-detect             only open/closed, skip service detection
--web-checks            check common leaks on web ports
--discover              find hidden pages (links, robots, sitemaps, comments, JS, common paths)
--discover-depth N      crawl depth in clicks from the home page (default 2)
--discover-max-pages N  max pages to fetch per web port (default 150)
--discover-concurrency N  parallel HTTP requests per web port (default 8)
--wordlist FILE         extra paths to probe, one per line
--no-wordlist           with --discover: follow links only, don't probe common paths
--no-rdns               skip reverse DNS
--json FILE             save the result as JSON
--html FILE             save an HTML report
--diff FILE             compare with a previous JSON scan
--watch SEC             rescan every N seconds and report changes
--fail-on LEVEL         low | medium | high | critical
--no-color              disable colours (the NO_COLOR env var works too; FORCE_COLOR=1 forces them)
```

**Exit codes:** `0` OK - `1` error - `2` `--diff` found changes - `3` `--fail-on` triggered - `130` interrupted.

## How it works

1. Resolves the target and scans each IP (up to `--max-ips`) with an async TCP connect scan.
2. Every open port is inspected concurrently while the scan keeps running, so results stream in live.
3. With `--discover`, every web port is then crawled and probed for hidden pages.
4. Findings are derived from what the services actually answered, then scored (critical 35, high 18, medium 8, low 3 points; capped at 100).
5. Grade: `A` = 0, `B` = 1-9, `C` = 10-24, `D` = 25-49, `F` = 50+.

## Development

```bash
python3 -m unittest discover -s tests
```

The tests start local fake services (SSH, Redis, HTTP, HTTPS with a self-signed certificate) and scan them,
a fake website with hidden pages, a catch-all single-page app (to prove there are no false positives),
plus unit tests for the adaptive-timeout / retry logic and the link parsers. The HTTPS test needs the `openssl` CLI and is skipped without it.
