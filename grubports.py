#!/usr/bin/env python3
"""GrubPorts - an async port scanner for websites with exposure analysis.

No root and no third-party packages needed (standard library only, Python 3.9+).

Unlike a bare port scanner, GrubPorts:
  * tunes its own timeout to the target's RTT and its speed to OS limits;
  * identifies services from real responses (banner, HTTP, TLS), not port numbers;
  * inspects TLS certificates (expiry, self-signed, legacy TLS 1.0/1.1);
  * flags dangerous exposed services (Redis/Docker/Elasticsearch without auth, ...);
  * notices when a site sits behind a CDN/WAF and warns that ports belong to the CDN;
  * profiles the firewall (DROP vs REJECT);
  * computes an A-F exposure grade;
  * compares scans (--diff) and watches for changes (--watch);
  * writes JSON and self-contained HTML reports.

Only scan systems you own or have explicit permission to test.
"""
from __future__ import annotations

import argparse
import asyncio
import errno
import html
import json
import os
import random
import re
import socket
import ssl
import sys
import tempfile
import time
import warnings
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlparse

VERSION = "1.0.0"

# --------------------------------------------------------------------------- #
#  Reference data
# --------------------------------------------------------------------------- #

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 69: "tftp",
    80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind", 119: "nntp", 123: "ntp",
    135: "msrpc", 137: "netbios-ns", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    179: "bgp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog",
    543: "klogin", 554: "rtsp", 587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync",
    993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl",
    2181: "zookeeper", 2375: "docker", 2376: "docker-tls", 2379: "etcd", 3000: "http-alt",
    3128: "squid", 3306: "mysql", 3389: "rdp", 4369: "epmd", 4443: "https-alt", 5000: "http-alt",
    5060: "sip", 5432: "postgresql", 5555: "adb", 5601: "kibana", 5672: "amqp", 5900: "vnc",
    5984: "couchdb", 6379: "redis", 6443: "kubernetes-api", 7001: "weblogic", 8000: "http-alt",
    8008: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8086: "influxdb", 8088: "http-alt",
    8443: "https-alt", 8500: "consul", 8888: "http-alt", 9000: "http-alt", 9042: "cassandra",
    9090: "http-alt", 9092: "kafka", 9200: "elasticsearch", 9300: "elasticsearch-transport",
    9443: "https-alt", 10000: "webmin", 10250: "kubelet", 11211: "memcached",
    15672: "rabbitmq-mgmt", 27017: "mongodb", 27018: "mongodb", 50000: "db2",
}

TOP_PORTS = sorted(set(list(SERVICES) + [
    81, 82, 83, 84, 85, 88, 444, 591, 593, 1025, 1026, 1027, 1028, 1029, 2000, 2001, 2222,
    3001, 4000, 4040, 4444, 4567, 5001, 5050, 5800, 5901, 6000, 6666, 7000, 7002, 7070, 7443,
    7547, 8001, 8002, 8010, 8082, 8083, 8085, 8089, 8090, 8181, 8222, 8333, 8444, 8800,
    8880, 8899, 9001, 9091, 9999, 10001, 49152, 49153, 49154, 49155,
]))

PRESETS = {
    "top": TOP_PORTS,
    "web": [80, 81, 82, 443, 444, 591, 593, 2082, 2083, 2086, 2087, 2095, 2096, 3000, 3001,
            4443, 5000, 5001, 7001, 7443, 8000, 8001, 8008, 8080, 8081, 8082, 8083, 8085,
            8088, 8090, 8181, 8443, 8444, 8800, 8880, 8888, 9000, 9090, 9443, 10000],
    "db": [1433, 1521, 2181, 2379, 3306, 5432, 5984, 6379, 7474, 8086, 9042, 9092, 9200,
           9300, 11211, 27017, 27018, 28017, 50000],
    "1024": list(range(1, 1025)),
    "all": list(range(1, 65536)),
}

# Ports where TLS is expected (we try TLS first, then plain TCP).
TLS_PORTS = {443, 465, 636, 853, 993, 995, 2083, 2087, 2096, 2376, 4443, 6443, 7443, 8443, 9443}

# Active probes for services that stay silent until spoken to.
PG_SSLREQUEST = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
SPECIAL_PROBES = {
    6379: b"PING\r\n",
    11211: b"version\r\n",
    5432: PG_SSLREQUEST,
}

# port -> (severity, title, explanation, remediation)
RISKY = {
    21: ("medium", "FTP is exposed", "FTP sends logins and passwords in clear text.",
         "Switch to SFTP/FTPS or block the port in the firewall."),
    23: ("high", "Telnet is exposed", "Telnet is unencrypted and constantly attacked by botnets.",
         "Disable Telnet and use SSH."),
    111: ("medium", "rpcbind is exposed", "Leaks the list of RPC services and is abused for DDoS amplification.",
          "Block the port from the outside."),
    135: ("high", "MS RPC is exposed", "The Windows RPC port must not be reachable from the internet.",
          "Block it at the perimeter."),
    139: ("high", "NetBIOS is exposed", "Leaks Windows host and file-share information.", "Block it at the perimeter."),
    445: ("high", "SMB is exposed", "SMB on the internet is a classic vector for ransomware and worms.",
          "Block it at the perimeter; allow access via VPN only."),
    873: ("medium", "rsync is exposed", "Anonymous rsync often serves files to anyone.", "Restrict access by IP."),
    1433: ("high", "MS SQL Server reachable from outside", "A database must not be reachable from the internet.",
           "Close the port; connect through a VPN/SSH tunnel."),
    1521: ("high", "Oracle DB reachable from outside", "A database must not be reachable from the internet.",
           "Close the port; connect through a VPN/SSH tunnel."),
    1883: ("medium", "MQTT is exposed", "A broker without auth lets anyone read and publish messages.",
           "Enable authentication and TLS, restrict access."),
    2049: ("high", "NFS is exposed", "A network file system is reachable from outside.", "Block it at the perimeter."),
    2181: ("high", "ZooKeeper is exposed", "ZooKeeper has no protection by default.", "Block it at the perimeter."),
    2375: ("high", "Docker API is exposed", "The Docker API without TLS gives full control of the host.",
           "Do not publish 2375; use 2376 with mTLS, or SSH."),
    2379: ("high", "etcd is exposed", "etcd stores cluster secrets; without auth anyone can read them.",
           "Close the port and enable mTLS."),
    3306: ("high", "MySQL/MariaDB reachable from outside", "A database must not be reachable from the internet.",
           "Bind to 127.0.0.1 or block it in the firewall."),
    3389: ("high", "RDP is exposed", "RDP is the top brute-force and exploit target (BlueKeep, etc.).",
           "Close the port; use a VPN or RD Gateway."),
    4369: ("medium", "Erlang EPMD is exposed", "Lets anyone enumerate Erlang/RabbitMQ nodes.", "Close the port."),
    5432: ("high", "PostgreSQL reachable from outside", "A database must not be reachable from the internet.",
           "Set listen_addresses and pg_hba.conf, block it in the firewall."),
    5555: ("high", "Android Debug Bridge is exposed", "ADB gives a remote shell without a password.", "Close the port."),
    5900: ("high", "VNC is exposed", "Remote desktop with weak protection.", "Close the port; use a VPN."),
    5984: ("high", "CouchDB reachable from outside", "A database must not be reachable from the internet.",
           "Close the port."),
    6379: ("high", "Redis reachable from outside", "Redis is not designed to be exposed.",
           "Close the port and set requirepass."),
    8500: ("medium", "Consul is exposed", "The Consul HTTP API can reveal cluster configuration.", "Close the port."),
    9200: ("high", "Elasticsearch reachable from outside", "A search database must not be reachable from the internet.",
           "Close the port and enable authentication."),
    9300: ("high", "Elasticsearch transport is exposed", "The inter-node cluster port is reachable from outside.",
           "Close the port."),
    10250: ("high", "Kubelet API is exposed", "The kubelet allows command execution in pods.",
            "Close the port and disable anonymous auth."),
    11211: ("high", "Memcached reachable from outside",
            "An open memcached can be read by anyone and is abused for DDoS amplification.",
            "Bind to 127.0.0.1 or block it in the firewall."),
    27017: ("high", "MongoDB reachable from outside", "A database must not be reachable from the internet.",
            "Bind to 127.0.0.1 and enable authentication."),
    27018: ("high", "MongoDB reachable from outside", "A database must not be reachable from the internet.",
            "Bind to 127.0.0.1 and enable authentication."),
}

# (regex over HTTP body) -> (service, escalated severity, text)
HTTP_FINGERPRINTS = [
    (re.compile(r'"ApiVersion"\s*:\s*"[\d.]+"'), "docker", "critical",
     "The Docker API answers without authentication - this is remote code execution on the host."),
    (re.compile(r'"cluster_name"\s*:|You Know, for Search'), "elasticsearch", "critical",
     "Elasticsearch serves data without authentication - anyone can read and wipe indices."),
    (re.compile(r'"couchdb"\s*:\s*"Welcome"'), "couchdb", "high", "CouchDB answers without authentication."),
    (re.compile(r'"etcdserver"\s*:'), "etcd", "critical", "etcd answers without authentication."),
    (re.compile(r"<title>RabbitMQ Management</title>", re.I), "rabbitmq-mgmt", "medium",
     "The RabbitMQ management panel is reachable from the internet."),
    (re.compile(r"<title>(phpMyAdmin|Adminer)[^<]*</title>", re.I), "db-admin", "high",
     "A database admin web UI is reachable from the internet."),
]

CDN_SIGNS = [
    ("Cloudflare", lambda h: "cf-ray" in h or "cloudflare" in h.get("server", "").lower()),
    ("Amazon CloudFront", lambda h: "x-amz-cf-id" in h or "cloudfront" in h.get("via", "").lower()),
    ("Fastly", lambda h: "fastly" in h.get("x-served-by", "").lower() or "x-fastly-request-id" in h),
    ("Akamai", lambda h: "akamai" in h.get("server", "").lower() or "x-akamai-transformed" in h),
    ("Sucuri", lambda h: "x-sucuri-id" in h or "sucuri" in h.get("server", "").lower()),
    ("DDoS-Guard", lambda h: "ddos-guard" in h.get("server", "").lower()),
    ("Imperva", lambda h: "x-iinfo" in h or "incapsula" in h.get("x-cdn", "").lower()),
    ("Vercel", lambda h: "x-vercel-id" in h or h.get("server", "").lower() == "vercel"),
    ("Netlify", lambda h: h.get("server", "").lower() == "netlify"),
]

# Optional web path checks (--web-checks): path, test, severity, description.
WEB_CHECKS = [
    ("/.git/HEAD", lambda s, b: s == 200 and b.lstrip().startswith(b"ref:"), "high",
     "The .git directory is exposed - the site's source code can be downloaded."),
    ("/.env", lambda s, b: s == 200 and re.search(rb"(?m)^[A-Z][A-Z0-9_]{2,}=", b) is not None, "critical",
     "A .env file is served over HTTP - it usually holds passwords and keys."),
    ("/server-status", lambda s, b: s == 200 and b"Apache Server Status" in b, "medium",
     "Apache server-status is exposed (reveals requests and clients)."),
    ("/phpinfo.php", lambda s, b: s == 200 and b"phpinfo()" in b, "medium",
     "phpinfo() is reachable - it reveals the server configuration."),
    ("/.DS_Store", lambda s, b: s == 200 and b.startswith(b"\x00\x00\x00\x01Bud1"), "low",
     ".DS_Store is reachable - it reveals the directory structure."),
]

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_WEIGHT = {"info": 0, "low": 3, "medium": 8, "high": 18, "critical": 35}
SEV_LABEL = {"info": "INFO", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}

# --------------------------------------------------------------------------- #
#  Output
# --------------------------------------------------------------------------- #

USE_COLOR = False


def paint(text, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else str(text)


SEV_COLOR = {"info": "2", "low": "36", "medium": "33", "high": "31", "critical": "1;97;41"}


def sev_tag(sev: str) -> str:
    return paint(f" {SEV_LABEL[sev]} ", SEV_COLOR[sev])


def eprint(*a, **kw):
    print(*a, file=sys.stderr, **kw)


# --------------------------------------------------------------------------- #
#  Targets and ports
# --------------------------------------------------------------------------- #

def parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        lo_s, _, hi_s = part.partition("-")
        lo, hi = int(lo_s), int(hi_s or lo_s)
        if not (1 <= lo <= hi <= 65535):
            raise ValueError(f"invalid port range: {part}")
        ports.update(range(lo, hi + 1))
    if not ports:
        raise ValueError("empty port list")
    return sorted(ports)


def normalize_target(target: str) -> tuple[str, int | None]:
    """URL / domain / IP -> (host, port from the URL or None)."""
    t = target.strip()
    if "://" not in t:
        t = "//" + t
    u = urlparse(t)
    if not u.hostname:
        raise ValueError(f"could not extract a host from '{target}'")
    return u.hostname, u.port


def is_ip(host: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            pass
    return False


async def resolve(host: str, want_v6: bool, max_ips: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    v4, v6 = [], []
    for fam, _, _, _, sa in infos:
        ip = sa[0]
        if fam == socket.AF_INET and ip not in v4:
            v4.append(ip)
        elif fam == socket.AF_INET6 and ip not in v6:
            v6.append(ip)
    ips = v4 + (v6 if want_v6 or not v4 else [])
    return ips[:max_ips]


async def reverse_dns(ip: str) -> str:
    try:
        loop = asyncio.get_running_loop()
        name, _ = await asyncio.wait_for(loop.getnameinfo((ip, 0), socket.NI_NAMEREQD), 2.0)
        return name
    except Exception:
        return ""


def fd_budget() -> int:
    """How many sockets we can hold open at once; tries to raise the OS limit."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = 65536 if hard == resource.RLIM_INFINITY else min(hard, 65536)
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = target
        return max(32, soft - 64)
    except Exception:
        return 900


# --------------------------------------------------------------------------- #
#  Low-level network I/O
# --------------------------------------------------------------------------- #

LOCAL_RESOURCE_ERRNOS = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM}


async def tcp_probe(ip: str, port: int, timeout: float):
    """-> (state, rtt, err); state: open | closed | filtered | error (we ran out of resources)."""
    t0 = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except asyncio.TimeoutError:
        return "filtered", None, None
    except ConnectionRefusedError:
        return "closed", time.perf_counter() - t0, None
    except OSError as e:
        if e.errno in LOCAL_RESOURCE_ERRNOS:
            return "error", None, e
        return "filtered", None, e
    rtt = time.perf_counter() - t0
    w.close()
    return "open", rtt, None


async def close_writer(w):
    try:
        w.close()
        await asyncio.wait_for(w.wait_closed(), 0.5)
    except Exception:
        pass


async def read_some(r, timeout: float, limit: int = 4096) -> bytes:
    try:
        return await asyncio.wait_for(r.read(limit), timeout)
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return b""


def http_complete(buf: bytes) -> bool:
    if not buf.startswith(b"HTTP/"):
        return False
    i = buf.find(b"\r\n\r\n")
    if i < 0:
        return False
    body = len(buf) - i - 4
    m = re.search(rb"(?i)content-length:\s*(\d+)", buf[:i])
    return body >= (min(int(m.group(1)), 4096) if m else 4096)


async def read_response(r, timeout: float, limit: int = 16384) -> bytes:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    buf = b""
    while len(buf) < limit and not http_complete(buf):
        left = deadline - loop.time()
        if left <= 0:
            break
        chunk = await read_some(r, left)
        if not chunk:
            break
        buf += chunk
    return buf


def http_request(host: str, path: str = "/") -> bytes:
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: GrubPorts/{VERSION}\r\n"
            f"Accept: */*\r\nConnection: close\r\n\r\n").encode()


def _unverified_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _decode_der(der: bytes) -> dict:
    """Parse a certificate that failed verification (getpeercert() is empty then)."""
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            path = f.name
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _flat(name) -> dict:
    d = {}
    for rdn in name or ():
        for k, v in rdn:
            d[k] = v
    return d


def parse_cert(cert: dict) -> dict:
    if not cert:
        return {}
    subj, iss = _flat(cert.get("subject")), _flat(cert.get("issuer"))
    out = {
        "subject": subj.get("commonName", ""),
        "issuer": iss.get("organizationName") or iss.get("commonName", ""),
        "san": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:20],
        "self_signed": bool(subj) and subj == iss,
    }
    if cert.get("notAfter"):
        try:
            ts = ssl.cert_time_to_seconds(cert["notAfter"])
            out["not_after"] = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
            out["days_left"] = int((ts - time.time()) // 86400)
        except Exception:
            pass
    return out


def _tls_info(w, verify_error, verified: bool) -> dict:
    so = w.get_extra_info("ssl_object")
    cipher = so.cipher() or ("", "", 0)
    info = {"version": so.version(), "cipher": cipher[0], "bits": cipher[2],
            "verified": verified, "verify_error": verify_error, "legacy": []}
    cert = so.getpeercert() if verified else {}
    if not cert:
        der = so.getpeercert(binary_form=True)
        cert = _decode_der(der) if der else {}
    info.update(parse_cert(cert))
    return info


async def tls_open(ip: str, port: int, sni: str | None, timeout: float):
    """Open a TLS connection. With a hostname: verify the certificate first, then retry without."""
    verify_error = None
    if sni:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(
                ip, port, ssl=ssl.create_default_context(), server_hostname=sni,
                ssl_handshake_timeout=timeout), timeout + 0.5)
            return r, w, _tls_info(w, None, True)
        except ssl.SSLCertVerificationError as e:
            verify_error = e.verify_message or str(e)
    r, w = await asyncio.wait_for(asyncio.open_connection(
        ip, port, ssl=_unverified_ctx(), server_hostname=sni or "",
        ssl_handshake_timeout=timeout), timeout + 0.5)
    return r, w, _tls_info(w, verify_error, False)


async def legacy_tls_versions(ip: str, port: int, sni: str | None, timeout: float) -> list[str]:
    """Does the server accept legacy TLS 1.0 / 1.1? (best effort: depends on the local OpenSSL build)"""
    found = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for label, attr in (("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1_1")):
            try:
                ctx = _unverified_ctx()
                v = getattr(ssl.TLSVersion, attr)
                ctx.minimum_version = v
                ctx.maximum_version = v
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except (ValueError, ssl.SSLError, AttributeError):
                continue
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(
                    ip, port, ssl=ctx, server_hostname=sni or "", ssl_handshake_timeout=timeout),
                    timeout + 0.5)
            except Exception:
                continue
            found.append(label)
            await close_writer(w)
    return found


# --------------------------------------------------------------------------- #
#  Service detection
# --------------------------------------------------------------------------- #

def clean_banner(data: bytes, limit: int = 160) -> str:
    text = data.decode("latin-1", errors="replace")
    line = text.replace("\r", "\n").split("\n", 1)[0]
    line = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in line)
    return line[:limit].strip(". ") if line.strip(". ") else ""


def parse_http(data: bytes) -> dict | None:
    m = re.match(rb"HTTP/\d(?:\.\d)? (\d{3})", data)
    if not m:
        return None
    head, _, body = data.partition(b"\r\n\r\n")
    headers: dict[str, str] = {}
    for line in head.decode("latin-1", errors="replace").split("\r\n")[1:]:
        k, sep, v = line.partition(":")
        if sep:
            headers.setdefault(k.strip().lower(), v.strip())
    text = body.decode("utf-8", errors="replace")
    t = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    return {
        "status": int(m.group(1)),
        "server": headers.get("server", ""),
        "powered_by": headers.get("x-powered-by", ""),
        "title": re.sub(r"\s+", " ", html.unescape(t.group(1))).strip()[:100] if t else "",
        "location": headers.get("location", ""),
        "headers": headers,
        "body_sample": text[:600],
    }


def classify(data: bytes, port: int) -> dict:
    """Identify the protocol from the first bytes of a response."""
    out: dict = {"service": None, "product": "", "banner": clean_banner(data)}
    low = data.lower()
    if not data:
        return out
    if b"plain http request was sent to https" in low or b"speaking plain http to an ssl" in low \
            or b"client sent an http request to an https" in low or data[:2] == b"\x15\x03":
        out["tls_hint"] = True
        return out
    http = parse_http(data)
    if http:
        out.update(service="http", http=http, product=http["server"])
        return out
    if data.startswith(b"SSH-"):
        m = re.match(rb"SSH-[\d.]+-([^\r\n]+)", data)
        out.update(service="ssh", product=m.group(1).decode(errors="replace").replace("_", " ")[:80] if m else "")
    elif data.startswith(b"RFB "):
        out.update(service="vnc", product=data[:11].decode(errors="replace").strip())
    elif data[:1] == b"\xff" and len(data) >= 3 and 0xfb <= data[1] <= 0xfe:
        out.update(service="telnet")
    elif data.startswith(b"220"):
        text = data[4:].decode(errors="replace").split("\r\n")[0][:100]
        if "ftp" in text.lower() or port in (21, 990):
            out.update(service="ftp", product=text)
        elif re.search(r"smtp|mail|postfix|exim|sendmail", text, re.I) or port in (25, 465, 587):
            out.update(service="smtp", product=text)
        else:
            out.update(service="ftp/smtp", product=text)
    elif data.startswith(b"+OK"):
        out.update(service="pop3", product=clean_banner(data[3:]))
    elif data.startswith(b"* OK"):
        out.update(service="imap", product=clean_banner(data[4:]))
    elif data.startswith(b"+PONG") or data.startswith(b"-NOAUTH") or data.startswith(b"-DENIED") \
            or (data.startswith(b"-ERR") and (b"command" in low or b"protocol error" in low)):
        out.update(service="redis", redis_auth="none" if data.startswith(b"+PONG") else "required"
                   if data.startswith((b"-NOAUTH", b"-DENIED")) else None)
    elif data.startswith(b"VERSION "):
        out.update(service="memcached", product=clean_banner(data[8:]))
    elif len(data) > 6 and data[3] == 0 and data[4] == 10 and re.match(rb"\d", data[5:6]):
        ver = data[5:].split(b"\x00")[0].decode(errors="replace")
        out.update(service="mysql", product=("MariaDB " if "mariadb" in ver.lower() else "MySQL ") + ver)
    elif b"is not allowed to connect to this" in low and b"mysql" in low:
        out.update(service="mysql")
    elif port == 5432 and data in (b"S", b"N"):
        out.update(service="postgresql", product="TLS supported" if data == b"S" else "no TLS")
    return out


async def converse(r, w, host: str, port: int, passive: float) -> bytes:
    """Listen for a banner first, then send a suitable probe."""
    data = await read_some(r, passive)
    if data:
        return data
    probe = SPECIAL_PROBES.get(port) or http_request(host)
    w.write(probe)
    await w.drain()
    return await read_response(r, 1.5)


async def quick_exchange(ip: str, port: int, payload: bytes, timeout: float = 1.5) -> bytes:
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except Exception:
        return b""
    try:
        w.write(payload)
        await w.drain()
        return await read_some(r, timeout)
    except Exception:
        return b""
    finally:
        await close_writer(w)


async def detect_service(ip: str, port: int, host: str, sni: str | None, timeout: float = 3.0,
                         check_legacy: bool = True) -> dict:
    info: dict = {"service": SERVICES.get(port, "unknown"), "confidence": "port", "product": "",
                  "banner": "", "tls": None, "http": None}
    modes = ["tls", "plain"] if port in TLS_PORTS else ["plain", "tls"]
    for mode in modes:
        tinfo = None
        try:
            if mode == "tls":
                r, w, tinfo = await tls_open(ip, port, sni, timeout)
            else:
                r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except Exception:
            continue
        try:
            data = await converse(r, w, host, port, 0.6 if mode == "plain" else 0.4)
        except Exception:
            data = b""
        finally:
            await close_writer(w)
        res = classify(data, port)
        if res.get("tls_hint") and mode == "plain":
            continue
        if tinfo:
            info["tls"] = tinfo
        if res["service"]:
            info.update(service=res["service"], confidence="banner", product=res["product"],
                        banner=res["banner"], http=res.get("http"))
            if "redis_auth" in res:
                info["redis_auth"] = res["redis_auth"]
            if mode == "tls" and res["service"] == "http":
                info["service"] = "https"
            break
        if data and not info["banner"]:
            info["banner"] = res["banner"]
        if mode == "tls" and tinfo:
            if info["service"] in ("unknown", "http", "http-alt"):
                info["service"] = "ssl/tls"
            info["confidence"] = "banner"
            break

    # Follow-ups
    if info["service"] == "redis" and info.get("redis_auth") is None:
        pong = await quick_exchange(ip, port, b"PING\r\n")
        info["redis_auth"] = "none" if pong.startswith(b"+PONG") else "required" if pong.startswith(b"-") else None
    if info["http"]:
        sample = info["http"]["body_sample"] + " " + info["http"]["headers"].get("x-jenkins", "")
        for rx, name, sev, text in HTTP_FINGERPRINTS:
            if rx.search(sample) and info["http"]["status"] == 200:
                info["fingerprint"] = {"service": name, "severity": sev, "text": text}
                break
    if info["tls"] and check_legacy:
        info["tls"]["legacy"] = await legacy_tls_versions(ip, port, sni, timeout)
    return info


async def http_get(ip: str, port: int, host: str, tls: bool, sni: str | None, path: str,
                   timeout: float = 3.0) -> tuple[int, bytes]:
    try:
        if tls:
            r, w, _ = await tls_open(ip, port, sni, timeout)
        else:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except Exception:
        return 0, b""
    try:
        w.write(http_request(host, path))
        await w.drain()
        data = await read_response(r, 2.0)
    except Exception:
        data = b""
    finally:
        await close_writer(w)
    m = re.match(rb"HTTP/\d(?:\.\d)? (\d{3})", data)
    if not m:
        return 0, b""
    return int(m.group(1)), data.partition(b"\r\n\r\n")[2]


async def run_web_checks(ip: str, port: int, host: str, tls: bool, sni: str | None) -> list[dict]:
    hits = []
    for path, test, sev, text in WEB_CHECKS:
        status, body = await http_get(ip, port, host, tls, sni, path)
        if status and test(status, body):
            hits.append({"path": path, "severity": sev, "text": text})
    return hits


# --------------------------------------------------------------------------- #
#  Port scanner
# --------------------------------------------------------------------------- #

class PortScanner:
    """Async connect scanner with adaptive timeout and speed.

    * timeout = 3 x p90(RTT) + 0.15 s from measured replies (open/closed), capped by --timeout;
    * concurrency ramps up in steps and is halved when the OS runs out of descriptors/buffers;
    * ports that timed out under the shortened timeout are rechecked with the full timeout
      (skipped when almost everything is filtered - a retry would be pointless).
    """

    def __init__(self, ip: str, ports: list[int], max_timeout: float = 1.5, max_conc: int = 500,
                 on_open=None, on_progress=None):
        ports = list(ports)
        random.shuffle(ports)  # spread the load across the target evenly
        self.ip, self.all_ports = ip, ports
        self.max_timeout = max_timeout
        self.cap = max(1, min(max_conc, fd_budget()))
        self.limit = min(self.cap, 150)
        self.rtts: deque[float] = deque(maxlen=64)
        self.states: dict[int, str] = {}
        self.open_rtt: dict[int, float] = {}
        self.on_open, self.on_progress = on_open, on_progress
        self.done = 0
        self._ramp = 0
        self.queue: deque[int] = deque()
        self.retried = 0

    def timeout(self) -> float:
        if len(self.rtts) < 5:
            return self.max_timeout
        p90 = sorted(self.rtts)[int(len(self.rtts) * 0.9) - 1]
        return min(self.max_timeout, max(0.25, p90 * 3 + 0.15))

    async def _worker(self, idx: int, fixed: float | None, count: bool):
        while self.queue:
            if idx >= self.limit:
                await asyncio.sleep(0.05)
                continue
            try:
                port = self.queue.popleft()
            except IndexError:
                break
            state, rtt, _ = await tcp_probe(self.ip, port, fixed or self.timeout())
            if state == "error":  # out of local resources: slow down and redo this port
                self.queue.append(port)
                self.limit = max(10, self.limit // 2)
                self.cap = max(self.limit, int(self.cap * 0.8))
                await asyncio.sleep(0.2)
                continue
            if rtt is not None:
                self.rtts.append(rtt)
            self.states[port] = state
            if state == "open":
                self.open_rtt[port] = rtt or 0.0
                if self.on_open:
                    self.on_open(port, rtt or 0.0)
            if count:
                self.done += 1
                if self.on_progress:
                    self.on_progress(self.done, len(self.all_ports))
            self._ramp += 1
            if self._ramp >= 100 and self.limit < self.cap:
                self.limit = min(self.cap, self.limit + 50)
                self._ramp = 0

    async def _pass(self, ports: list[int], fixed: float | None, count: bool):
        self.queue = deque(ports)
        n = min(self.cap, len(ports))
        await asyncio.gather(*(self._worker(i, fixed, count) for i in range(n)))

    async def run(self) -> dict[int, str]:
        await self._pass(self.all_ports, None, True)
        filtered = [p for p, s in self.states.items() if s == "filtered"]
        if filtered and self.timeout() < self.max_timeout and len(filtered) <= max(20, 0.3 * len(self.all_ports)):
            self.retried = len(filtered)
            await self._pass(filtered, self.max_timeout, False)
        return self.states


# --------------------------------------------------------------------------- #
#  Analysis
# --------------------------------------------------------------------------- #

def _finding(sev, port, title, detail, fix="", ip=None) -> dict:
    return {"severity": sev, "port": port, "title": title, "detail": detail, "fix": fix, "ips": [ip] if ip else []}


def detect_cdn(ports: list[dict]) -> list[str]:
    found = []
    for p in ports:
        h = (p.get("http") or {}).get("headers") or {}
        for name, test in CDN_SIGNS:
            if name not in found and test(h):
                found.append(name)
    return found


def analyze(ports: list[dict], has_hostname: bool) -> list[dict]:
    findings: list[dict] = []

    for p in ports:
        ip, port = p["ip"], p["port"]
        add = lambda *a, **k: findings.append(_finding(*a, ip=ip, **k))  # noqa: E731

        # 1. Dangerous services
        risk = RISKY.get(port)
        fp = p.get("fingerprint")
        escalated = False
        if p.get("service") == "redis" and p.get("redis_auth") == "none":
            add("critical", port, "Redis without a password",
                "Redis answers PING without authentication: data can be read and changed, "
                "and often RCE is possible via CONFIG SET.",
                "Close the port, set requirepass and bind 127.0.0.1.")
            escalated = True
        elif p.get("service") == "memcached":
            add("critical", port, "Memcached answers without authentication",
                "An open memcached can be read by anyone and is abused for DDoS amplification.",
                "Bind to 127.0.0.1 or block it in the firewall.")
            escalated = True
        elif fp and SEV_ORDER[fp["severity"]] >= 2:
            add(fp["severity"], port, f"{fp['service']}: open API", fp["text"],
                "Close the port or enable authentication.")
            escalated = True
        if risk and not escalated:
            add(risk[0], port, risk[1], risk[2], risk[3])
        if port == 22 or p.get("service") == "ssh":
            add("info", port, "SSH is open", f"{p.get('product') or 'SSH'}. Make sure password login is disabled.",
                "Set PasswordAuthentication no; use fail2ban or IP allow-lists.")

        # 2. HTTP
        http = p.get("http")
        if http:
            h = http["headers"]
            if re.search(r"\d+\.\d+", http.get("server", "")):
                add("low", port, "Server header discloses the version", f"Server: {http['server']}",
                    "Hide the version (server_tokens off / ServerTokens Prod).")
            if http.get("powered_by"):
                add("low", port, "X-Powered-By header discloses the technology", f"X-Powered-By: {http['powered_by']}",
                    "Remove the X-Powered-By header.")
            if p["service"] == "https" and 200 <= http["status"] < 300:
                missing = [n for n in ("strict-transport-security", "x-content-type-options") if n not in h]
                if "content-security-policy" not in h and "x-frame-options" not in h:
                    missing.append("content-security-policy/x-frame-options")
                if missing:
                    add("low", port, "Security headers are missing", ", ".join(missing),
                        "Add HSTS, X-Content-Type-Options, and CSP or X-Frame-Options.")
        for hit in p.get("web", []):
            add(hit["severity"], port, f"{hit['path']} is exposed", hit["text"],
                f"Block access to {hit['path']} in the web server.")

        # 3. TLS
        t = p.get("tls")
        if t:
            dl = t.get("days_left")
            if dl is not None and dl < 0:
                add("high", port, "Certificate has expired", f"Expired on {t.get('not_after')} ({-dl} days ago).",
                    "Reissue the certificate.")
            elif dl is not None and dl < 14:
                add("high", port, "Certificate expires soon", f"{dl} days left (until {t.get('not_after')}).",
                    "Renew the certificate.")
            elif dl is not None and dl < 30:
                add("medium", port, "Certificate expires within a month", f"{dl} days left.",
                    "Set up auto-renewal (certbot/ACME).")
            if t.get("self_signed"):
                add("medium", port, "Self-signed certificate", f"Subject: {t.get('subject') or '-'}.",
                    "Use a certificate from a trusted CA (e.g. Let's Encrypt).")
            elif t.get("verify_error") and has_hostname and "expired" not in t["verify_error"]:
                add("medium", port, "Certificate failed verification", t["verify_error"],
                    "Check the chain and that the hostname matches the SAN.")
            if t.get("legacy"):
                add("medium", port, "Legacy TLS protocols enabled", "Server accepts: " + ", ".join(t["legacy"]) + ".",
                    "Keep only TLS 1.2 and 1.3.")

    # 4. Cross-port checks
    by_port = {}
    for p in ports:
        by_port.setdefault(p["port"], p)
    p80, tls_ports = by_port.get(80), [q for q in ports if q.get("tls")]
    if p80 and p80.get("http") and tls_ports:
        loc = p80["http"].get("location", "")
        if not (300 <= p80["http"]["status"] < 400 and loc.lower().startswith("https://")):
            findings.append(_finding("low", 80, "HTTP does not redirect to HTTPS",
                                     f"Got {p80['http']['status']} instead of a redirect to https://.",
                                     "Add a 301 redirect from HTTP to HTTPS.", ip=p80["ip"]))
    cdn = detect_cdn(ports)
    if cdn:
        findings.append(_finding("info", None, f"Site is behind {', '.join(cdn)}",
                                 "The ports found belong to the CDN/WAF edge, not to your server. "
                                 "Scan the real origin server separately by its IP.", ""))

    # Merge identical findings from different IPs
    merged: dict[tuple, dict] = {}
    for f in findings:
        key = (f["port"], f["title"])
        if key in merged:
            merged[key]["ips"] = sorted(set(merged[key]["ips"] + f["ips"]))
        else:
            merged[key] = f
    return sorted(merged.values(), key=lambda f: (-SEV_ORDER[f["severity"]], f["port"] or 0))


def score_and_grade(findings: list[dict]) -> tuple[int, str]:
    score = min(100, sum(SEV_WEIGHT[f["severity"]] for f in findings))
    grade = "A" if score == 0 else "B" if score <= 9 else "C" if score <= 24 else "D" if score <= 49 else "F"
    return score, grade


def firewall_profile(closed: int, filtered: int, opened: int) -> str:
    total = closed + filtered + opened
    if total == 0:
        return "no data"
    if filtered / total > 0.9:
        return "DROP: the host silently discards packets (stealth firewall)"
    if closed / total > 0.9:
        return "RST: closed ports answer instantly - probably no firewall in front (or REJECT)"
    if filtered == 0:
        return "no filtering"
    return "mixed policy: some ports are closed (RST), some silently dropped - filtering rules are in place"


# --------------------------------------------------------------------------- #
#  Scan comparison
# --------------------------------------------------------------------------- #

def _sig(p: dict) -> str:
    t = p.get("tls") or {}
    return "|".join([p.get("service", ""), p.get("product", ""), t.get("issuer", ""), t.get("not_after", "")])


def diff_scans(old: dict, new: dict) -> dict:
    """Compare by port number (robust against IP changes behind a CDN / round-robin DNS)."""
    o = {p["port"]: p for p in old.get("ports", [])}
    n = {p["port"]: p for p in new.get("ports", [])}
    changed = []
    for port in sorted(set(o) & set(n)):
        if _sig(o[port]) != _sig(n[port]):
            changed.append({"port": port, "before": _sig(o[port]).strip("|"), "after": _sig(n[port]).strip("|")})
    old_f = {(f["port"], f["title"]) for f in old.get("findings", [])}
    new_findings = [f for f in new.get("findings", []) if (f["port"], f["title"]) not in old_f]
    return {
        "opened": sorted(set(n) - set(o)),
        "closed": sorted(set(o) - set(n)),
        "changed": changed,
        "new_findings": new_findings,
        "score_before": old.get("score"), "score_after": new.get("score"),
    }


def diff_has_changes(d: dict) -> bool:
    return bool(d["opened"] or d["closed"] or d["changed"] or d["new_findings"])


def print_diff(d: dict, old_label: str):
    print(paint(f"\n== Changes since {old_label} ==", "1"))
    if not diff_has_changes(d):
        print("  No changes.")
        return
    for p in d["opened"]:
        print(f"  {paint('+ OPENED', '1;31')}   port {p}")
    for p in d["closed"]:
        print(f"  {paint('- closed', '32')}    port {p}")
    for c in d["changed"]:
        print(f"  {paint('~ changed', '33')}   port {c['port']}: '{c['before']}' -> '{c['after']}'")
    for f in d["new_findings"]:
        print(f"  {paint('! new finding', '1;33')} {sev_tag(f['severity'])} {f['title']}")
    if d["score_before"] is not None:
        print(f"  Exposure score: {d['score_before']} -> {d['score_after']}")


# --------------------------------------------------------------------------- #
#  Scan orchestration
# --------------------------------------------------------------------------- #

def describe_port(p: dict) -> str:
    bits = []
    prod = p.get("product") or ""
    http = p.get("http")
    if http and not prod:
        prod = http["server"]
    if prod:
        bits.append(prod)
    if http and http.get("title"):
        bits.append(f"\"{http['title'][:40]}\"")
    if http:
        bits.append(f"HTTP {http['status']}")
    t = p.get("tls")
    if t:
        s = t["version"] or "TLS"
        days = t.get("days_left")
        if days is not None:
            s += ", certificate expired" if days < 0 else f", certificate valid {days} more days"
        bits.append(s)
    if p.get("redis_auth") == "none":
        bits.append("NO PASSWORD")
    if not bits and p.get("banner"):
        bits.append(p["banner"][:60])
    return " | ".join(bits)


async def scan_ip(ip: str, ports: list[int], args, host: str, sni: str | None, live: bool) -> dict:
    sem = asyncio.Semaphore(20)
    tasks: dict[int, asyncio.Task] = {}
    started = time.perf_counter()
    last_draw = [0.0]
    show_progress = live and sys.stderr.isatty()

    async def inspect(port: int, rtt: float) -> dict:
        p = {"ip": ip, "port": port, "state": "open", "rtt_ms": round(rtt * 1000, 1),
             "service": SERVICES.get(port, "unknown"), "confidence": "port", "product": "",
             "banner": "", "tls": None, "http": None, "web": []}
        if not args.no_detect:
            async with sem:
                p.update(await detect_service(ip, port, host, sni))
                if args.web_checks and p["service"] in ("http", "https"):
                    p["web"] = await run_web_checks(ip, port, host, p["service"] == "https", sni)
        if live:
            if show_progress:
                eprint("\r" + " " * 70 + "\r", end="")
            svc = p["service"] + ("" if p["confidence"] == "banner" else "?")
            print(f"  {paint('[+]', '1;32')} {ip:<15} {paint(f'{port}/tcp', '1')}  {svc:<14} {describe_port(p)}", flush=True)
        return p

    def on_open(port: int, rtt: float):
        tasks[port] = asyncio.create_task(inspect(port, rtt))

    def on_progress(done: int, total: int):
        now = time.monotonic()
        if show_progress and (now - last_draw[0] > 0.1 or done == total):
            last_draw[0] = now
            pct = done * 100 // total
            eprint(f"\r  scanning {ip}: {done}/{total} ({pct}%)   ", end="", flush=True)

    scanner = PortScanner(ip, ports, args.timeout, args.concurrency, on_open, on_progress)
    states = await scanner.run()
    if show_progress:
        eprint("\r" + " " * 70 + "\r", end="")
    results = await asyncio.gather(*tasks.values())
    results.sort(key=lambda p: p["port"])
    counts = {s: sum(1 for v in states.values() if v == s) for s in ("open", "closed", "filtered")}
    return {
        "ip": ip, "rdns": await reverse_dns(ip) if not args.no_rdns else "",
        "stats": {**counts, "scanned": len(ports), "retried": scanner.retried,
                  "final_timeout_s": round(scanner.timeout(), 3), "concurrency": scanner.limit},
        "firewall": firewall_profile(counts["closed"], counts["filtered"], counts["open"]),
        "duration_s": round(time.perf_counter() - started, 2),
        "ports": results,
    }


async def scan_target(args, live: bool = False) -> dict:
    host, url_port = normalize_target(args.target)
    ports = list(args.port_list)
    if url_port and url_port not in ports:
        ports.append(url_port)
    sni = None if is_ip(host) else host
    ips = await resolve(host, args.ipv6, args.max_ips)
    if not ips:
        raise RuntimeError(f"could not resolve {host}")
    if live:
        print(f"  Target: {paint(host, '1')} -> {', '.join(ips)}   ports per IP: {len(ports)}", flush=True)
    t0 = time.perf_counter()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    ip_results = []
    for ip in ips:
        ip_results.append(await scan_ip(ip, ports, args, host, sni, live))
    all_ports = [p for r in ip_results for p in r["ports"]]
    findings = analyze(all_ports, sni is not None)
    score, grade = score_and_grade(findings)
    return {
        "tool": "GrubPorts", "version": VERSION, "target": args.target, "host": host,
        "started": started, "duration_s": round(time.perf_counter() - t0, 2),
        "hosts": [{k: v for k, v in r.items() if k != "ports"} for r in ip_results],
        "ports": all_ports, "cdn": detect_cdn(all_ports),
        "findings": findings, "score": score, "grade": grade,
    }


# --------------------------------------------------------------------------- #
#  Reports
# --------------------------------------------------------------------------- #

GRADE_COLOR = {"A": "1;32", "B": "32", "C": "33", "D": "1;33", "F": "1;31"}


def print_report(scan: dict):
    print(paint("\n== Summary ==", "1"))
    for h in scan["hosts"]:
        s = h["stats"]
        rd = f" ({h['rdns']})" if h.get("rdns") else ""
        print(f"  {paint(h['ip'], '1')}{rd}: {paint(s['open'], '1;32')} open, {s['closed']} closed, "
              f"{s['filtered']} filtered  | {h['duration_s']} s, timeout {s['final_timeout_s']} s")
        print(f"      firewall: {h['firewall']}")
    if scan["cdn"]:
        print(f"  {paint('CDN/WAF:', '1;36')} {', '.join(scan['cdn'])} - the ports above belong to the CDN, not the origin server")
    if scan["ports"]:
        print(paint("\n  Open ports", "1"))
        for p in scan["ports"]:
            print(f"    {p['ip']:<15} {p['port']:>5}/tcp  {p['service']:<14} {describe_port(p)}")
    print(paint("\n  Findings", "1"))
    if not scan["findings"]:
        print("    No issues found.")
    for f in scan["findings"]:
        where = f"port {f['port']}" if f["port"] else "site"
        print(f"    {sev_tag(f['severity'])} {paint(f['title'], '1')}  ({where})")
        print(f"        {f['detail']}")
        if f["fix"]:
            print(f"        {paint('->', '32')} {f['fix']}")
    g = scan["grade"]
    print(f"\n  Exposure score: {paint(str(scan['score']) + '/100', GRADE_COLOR[g])}  "
          f"grade {paint(g, GRADE_COLOR[g])}  (A is best, F is worst)\n")


def render_html(scan: dict) -> str:
    e = html.escape
    rows = "".join(
        f"<tr><td>{e(p['ip'])}</td><td><b>{p['port']}</b>/tcp</td><td>{e(p['service'])}</td><td>{e(describe_port(p))}</td></tr>"
        for p in scan["ports"]) or "<tr><td colspan=4>No open ports</td></tr>"
    finds = "".join(
        f"<div class='f {f['severity']}'><span class='tag'>{SEV_LABEL[f['severity']]}</span> <b>{e(f['title'])}</b> "
        f"<small>{'port ' + str(f['port']) if f['port'] else 'site'}</small><p>{e(f['detail'])}</p>"
        + (f"<p class='fix'>&rarr; {e(f['fix'])}</p>" if f["fix"] else "") + "</div>"
        for f in scan["findings"]) or "<p>No issues found.</p>"
    hosts = "".join(
        f"<li><b>{e(h['ip'])}</b> {e(h.get('rdns', ''))} - {h['stats']['open']} open, {h['stats']['closed']} closed, "
        f"{h['stats']['filtered']} filtered<br><small>{e(h['firewall'])}</small></li>" for h in scan["hosts"])
    cdn = f"<p class='cdn'>CDN/WAF: {e(', '.join(scan['cdn']))}</p>" if scan["cdn"] else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>GrubPorts - {e(scan['host'])}</title>
<style>
:root{{--bg:#fff;--fg:#1b1f24;--mut:#667;--card:#f4f6f8;--bd:#d8dee4}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0f1317;--fg:#e6e9ec;--mut:#8b96a1;--card:#1a2027;--bd:#2c3540}}}}
body{{font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:960px;margin:0 auto;padding:16px}}
h1{{margin:.2em 0}} small,.mut{{color:var(--mut)}} table{{width:100%;border-collapse:collapse;margin:8px 0}}
td,th{{border-bottom:1px solid var(--bd);padding:6px 8px;text-align:left;vertical-align:top}}
.grade{{display:inline-block;font-size:48px;font-weight:700;padding:0 18px;border-radius:12px;background:var(--card)}}
.f{{background:var(--card);border-left:5px solid var(--bd);border-radius:6px;padding:8px 12px;margin:8px 0}}
.f p{{margin:.3em 0}} .fix{{color:#2a9d4a}} .tag{{font-size:11px;font-weight:700;padding:2px 6px;border-radius:4px;background:var(--bd)}}
.critical{{border-color:#d00}} .high{{border-color:#e5484d}} .medium{{border-color:#f5a623}} .low{{border-color:#3b9ac4}}
@media(max-width:600px){{td,th{{padding:4px}}}}
</style></head><body>
<h1>GrubPorts: {e(scan['host'])}</h1>
<p class="mut">{e(scan['started'])} &middot; {scan['duration_s']} s &middot; GrubPorts {e(scan['version'])}</p>
<p><span class="grade">{scan['grade']}</span> &nbsp; exposure score {scan['score']}/100</p>{cdn}
<ul>{hosts}</ul>
<h2>Open ports</h2><table><tr><th>IP</th><th>Port</th><th>Service</th><th>Details</th></tr>{rows}</table>
<h2>Findings</h2>{finds}
</body></html>"""


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="grubports", description="GrubPorts - a website port scanner with exposure analysis.",
                                 epilog="Only scan systems you own or have permission to test.")
    ap.add_argument("target", help="domain, URL or IP (e.g. example.com, https://example.com:8443)")
    ap.add_argument("-p", "--ports", help="ports: 22,80,8000-8100 (takes priority over --preset)")
    ap.add_argument("--preset", choices=sorted(PRESETS), default="top", help="port set (default: top)")
    ap.add_argument("-c", "--concurrency", type=int, default=500, help="max simultaneous connections (default 500)")
    ap.add_argument("-t", "--timeout", type=float, default=1.5, help="max connect timeout in seconds (default 1.5)")
    ap.add_argument("--ipv6", action="store_true", help="also scan IPv6 addresses")
    ap.add_argument("--max-ips", type=int, default=4, help="how many of the target's IPs to scan (default 4)")
    ap.add_argument("--no-detect", action="store_true", help="only open/closed, skip service detection")
    ap.add_argument("--web-checks", action="store_true", help="check common leaks (/.git, /.env, ...) on web ports")
    ap.add_argument("--no-rdns", action="store_true", help="skip reverse DNS")
    ap.add_argument("--json", metavar="FILE", help="save the result as JSON")
    ap.add_argument("--html", metavar="FILE", help="save an HTML report")
    ap.add_argument("--diff", metavar="FILE", help="compare with a previous JSON scan")
    ap.add_argument("--watch", type=int, metavar="SEC", help="rescan every N seconds and report changes")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                    help="exit with code 3 if a finding at or above this level exists (for CI)")
    ap.add_argument("--no-color", action="store_true", help="disable colors")
    ap.add_argument("--version", action="version", version=f"GrubPorts {VERSION}")
    return ap


def save_outputs(scan: dict, args):
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(scan, f, ensure_ascii=False, indent=2)
        eprint(f"  JSON saved: {args.json}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(render_html(scan))
        eprint(f"  HTML saved: {args.html}")


async def amain(args) -> int:
    code = 0
    previous = None
    old_label = ""
    if args.diff:
        with open(args.diff, encoding="utf-8") as f:
            previous = json.load(f)
        old_label = args.diff
    while True:
        scan = await scan_target(args, live=True)
        print_report(scan)
        save_outputs(scan, args)
        if previous is not None:
            d = diff_scans(previous, scan)
            print_diff(d, old_label)
            if diff_has_changes(d):
                code = max(code, 2)
                if args.watch and sys.stdout.isatty():
                    print("\a", end="")
        if args.fail_on and any(SEV_ORDER[f["severity"]] >= SEV_ORDER[args.fail_on] for f in scan["findings"]):
            code = 3
        if not args.watch:
            return code
        previous, old_label = scan, "the previous scan"
        print(paint(f"  Next scan in {args.watch} s (Ctrl+C to quit)...", "2"))
        await asyncio.sleep(args.watch)


def main(argv=None) -> int:
    global USE_COLOR
    args = build_parser().parse_args(argv)
    force = bool(os.environ.get("FORCE_COLOR"))
    USE_COLOR = (sys.stdout.isatty() or force) and not os.environ.get("NO_COLOR") and not args.no_color
    try:
        args.port_list = parse_ports(args.ports) if args.ports else PRESETS[args.preset]
        normalize_target(args.target)
    except ValueError as e:
        eprint(f"Error: {e}")
        return 1
    print(paint(f"GrubPorts {VERSION}", "1;36") + paint(" - only scan what you are allowed to scan.", "2"))
    try:
        return asyncio.run(amain(args))
    except KeyboardInterrupt:
        eprint("\nInterrupted.")
        return 130
    except (RuntimeError, OSError) as e:
        eprint(f"Error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
