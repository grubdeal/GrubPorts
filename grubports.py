#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
import errno
import hashlib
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
from html.parser import HTMLParser
from urllib.parse import quote, urljoin, urlparse

VERSION = "1.0.0"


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

TLS_PORTS = {443, 465, 636, 853, 993, 995, 2083, 2087, 2096, 2376, 4443, 6443, 7443, 8443, 9443}

PG_SSLREQUEST = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
SPECIAL_PROBES = {
    6379: b"PING\r\n",
    11211: b"version\r\n",
    5432: PG_SSLREQUEST,
}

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


USE_COLOR = False


def paint(text, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else str(text)


SEV_COLOR = {"info": "2", "low": "36", "medium": "33", "high": "31", "critical": "1;97;41"}


def sev_tag(sev: str) -> str:
    return paint(f" {SEV_LABEL[sev]} ", SEV_COLOR[sev])


def eprint(*a, **kw):
    print(*a, file=sys.stderr, **kw)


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


LOCAL_RESOURCE_ERRNOS = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM}


async def tcp_probe(ip: str, port: int, timeout: float):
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


def http_request(host: str, path: str = "/", version: str = "1.1") -> bytes:
    return (f"GET {path} HTTP/{version}\r\nHost: {host}\r\nUser-Agent: GrubPorts/{VERSION}\r\n"
            f"Accept: */*\r\nConnection: close\r\n\r\n").encode()


def _unverified_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _decode_der(der: bytes) -> dict:
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            path = f.name
        return ssl._ssl._test_decode_cert(path)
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


def clean_banner(data: bytes, limit: int = 160) -> str:
    text = data.decode("latin-1", errors="replace")
    line = text.replace("\r", "\n").split("\n", 1)[0]
    line = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in line)
    return line[:limit].strip(". ") if line.strip(". ") else ""


def parse_raw_response(data: bytes) -> dict | None:
    m = re.match(rb"HTTP/\d(?:\.\d)? (\d{3})", data)
    if not m:
        return None
    head, _, body = data.partition(b"\r\n\r\n")
    headers: dict[str, str] = {}
    for line in head.decode("latin-1", errors="replace").split("\r\n")[1:]:
        k, sep, v = line.partition(":")
        if sep:
            headers.setdefault(k.strip().lower(), v.strip())
    return {"status": int(m.group(1)), "headers": headers, "body": body}


def extract_title(text: str) -> str:
    t = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    return re.sub(r"\s+", " ", html.unescape(t.group(1))).strip()[:100] if t else ""


def parse_http(data: bytes) -> dict | None:
    raw = parse_raw_response(data)
    if not raw:
        return None
    headers = raw["headers"]
    text = raw["body"].decode("utf-8", errors="replace")
    return {
        "status": raw["status"],
        "server": headers.get("server", ""),
        "powered_by": headers.get("x-powered-by", ""),
        "title": extract_title(text),
        "location": headers.get("location", ""),
        "headers": headers,
        "body_sample": text[:600],
    }


def classify(data: bytes, port: int) -> dict:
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


class PortScanner:

    def __init__(self, ip: str, ports: list[int], max_timeout: float = 1.5, max_conc: int = 500,
                 on_open=None, on_progress=None):
        ports = list(ports)
        random.shuffle(ports)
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
            if state == "error":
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


def analyze(ports: list[dict], has_hostname: bool, discovery: list[dict] | None = None) -> list[dict]:
    findings: list[dict] = []

    for p in ports:
        ip, port = p["ip"], p["port"]
        add = lambda *a, **k: findings.append(_finding(*a, ip=ip, **k))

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

    findings.extend(discovery_findings(discovery or []))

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


def _sig(p: dict) -> str:
    t = p.get("tls") or {}
    return "|".join([p.get("service", ""), p.get("product", ""), t.get("issuer", ""), t.get("not_after", "")])


def diff_scans(old: dict, new: dict) -> dict:
    o = {p["port"]: p for p in old.get("ports", [])}
    n = {p["port"]: p for p in new.get("ports", [])}
    changed = []
    for port in sorted(set(o) & set(n)):
        if _sig(o[port]) != _sig(n[port]):
            changed.append({"port": port, "before": _sig(o[port]).strip("|"), "after": _sig(n[port]).strip("|")})
    old_f = {(f["port"], f["title"]) for f in old.get("findings", [])}
    new_findings = [f for f in new.get("findings", []) if (f["port"], f["title"]) not in old_f]
    return {
        "new_hidden": sorted(hidden_keys(new) - hidden_keys(old)),
        "opened": sorted(set(n) - set(o)),
        "closed": sorted(set(o) - set(n)),
        "changed": changed,
        "new_findings": new_findings,
        "score_before": old.get("score"), "score_after": new.get("score"),
    }


def diff_has_changes(d: dict) -> bool:
    return bool(d["opened"] or d["closed"] or d["changed"] or d["new_findings"] or d["new_hidden"])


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
    for port, path in d["new_hidden"]:
        print(f"  {paint('+ HIDDEN PAGE', '1;31')} port {port}: {path}")
    for f in d["new_findings"]:
        print(f"  {paint('! new finding', '1;33')} {sev_tag(f['severity'])} {f['title']}")
    if d["score_before"] is not None:
        print(f"  Exposure score: {d['score_before']} -> {d['score_after']}")


PROBE_LIMIT = 32768
CRAWL_LIMIT = 262144
MAX_JS_FILES = 25
EXIST_STATUSES = {200, 201, 202, 204, 206, 301, 302, 303, 307, 308, 401, 403, 405}
VISIBLE_SOURCES = {"root", "link", "form", "sitemap"}
STATIC_SKIP = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".css", ".woff", ".woff2", ".ttf",
               ".eot", ".otf", ".mp3", ".mp4", ".webm", ".map")
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
             "track", "wbr"}
DATA_ATTRS = ("data-href", "data-url", "data-link", "data-target-url")
HIDDEN_STYLE_RE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.I)
COMMENT_PATH_RE = re.compile(r"(?<![\w:/<>.\-])(/[A-Za-z0-9_~%\-]+(?:[./][A-Za-z0-9_~%\-]+)*/?)")
JS_PATH_RE = re.compile(r"[\"'`](/[A-Za-z0-9_~%\-]+(?:[./][A-Za-z0-9_~%\-]+)*/?)(?:\?[^\"'`\s]*)?[\"'`]")
ABS_URL_RE = re.compile(r"https?://[^\s\"'`<>()\\]+")
SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
VALID_PATH_RE = re.compile(r"/[A-Za-z0-9_~%\-./+,:@=]*")

WORDLIST = {
    "admin": [
        "/admin", "/admin/", "/administrator", "/admin.php", "/admin/login", "/login", "/login.php", "/signin",
        "/wp-admin/", "/wp-login.php", "/user/login", "/manager/html", "/phpmyadmin/", "/pma/", "/adminer.php",
        "/dashboard", "/console", "/panel", "/backend", "/cms", "/controlpanel", "/webadmin", "/siteadmin",
    ],
    "backup": [
        "/backup", "/backup/", "/backups/", "/backup.zip", "/backup.tar.gz", "/backup.sql", "/backup.bak",
        "/db.sql", "/dump.sql", "/database.sql", "/data.sql", "/site.zip", "/www.zip", "/web.zip", "/old",
        "/old/", "/bak", "/index.php.bak", "/config.php.bak", "/wp-config.php.bak", "/wp-config.php.old",
        "/.htpasswd",
    ],
    "vcs": ["/.git/config", "/.git/", "/.svn/entries", "/.svn/wc.db", "/.hg/hgrc", "/.gitignore"],
    "config": [
        "/.htaccess", "/web.config", "/WEB-INF/web.xml", "/config.json", "/config.yml", "/config.php",
        "/composer.json", "/composer.lock", "/package.json", "/.npmrc", "/docker-compose.yml", "/Dockerfile",
        "/.aws/credentials", "/.ssh/id_rsa", "/settings.py", "/appsettings.json",
    ],
    "debug": [
        "/actuator", "/actuator/env", "/actuator/health", "/debug", "/_debug", "/trace", "/status",
        "/server-info", "/info.php", "/test.php", "/test", "/elmah.axd", "/_profiler", "/telescope",
        "/horizon", "/metrics", "/health", "/healthz", "/error_log", "/logs/", "/log/", "/logs/error.log",
        "/access.log", "/debug.log",
    ],
    "api-docs": [
        "/swagger", "/swagger-ui.html", "/swagger-ui/", "/swagger.json", "/openapi.json", "/api-docs",
        "/v2/api-docs", "/api", "/api/", "/api/v1", "/graphql", "/graphiql", "/redoc", "/docs",
    ],
    "internal": [
        "/private/", "/secret", "/secrets", "/internal", "/staging", "/dev", "/beta", "/tmp", "/temp",
        "/uploads/", "/upload", "/files/", "/hidden", "/_next/static/", "/.well-known/security.txt",
        "/readme.html", "/README.md", "/CHANGELOG.md", "/crossdomain.xml",
    ],
}

SQL_DUMP = rb"(?i)(CREATE TABLE|INSERT INTO|DROP TABLE|mysqldump|PostgreSQL database dump)"
PHP_SOURCE = rb"<\?php"
ZIP_MAGIC = rb"\APK\x03\x04"
JSON_START = rb"\A\s*[\{\[]"

VALIDATORS = {
    "/.git/config": [rb"\[core\]"],
    "/.svn/entries": [rb"\ndir\n", rb"<wc-entries"],
    "/.svn/wc.db": [rb"\ASQLite format 3"],
    "/.hg/hgrc": [rb"\[paths\]", rb"\[ui\]"],
    "/WEB-INF/web.xml": [rb"<web-app"],
    "/web.config": [rb"<configuration"],
    "/.htpasswd": [rb"(?m)^[^\s:]+:(\$apr1\$|\{SHA\}|\$2[aby]\$|[A-Za-z0-9./]{13})"],
    "/.htaccess": [rb"(?mi)^\s*(RewriteEngine|RewriteRule|Deny from|Allow from|Options|Header|Require|AuthType|ErrorDocument)\b"],
    "/composer.json": [rb'\A\s*\{[\s\S]*"(require|name)"'],
    "/composer.lock": [rb'"packages"\s*:'],
    "/package.json": [rb'\A\s*\{[\s\S]*"(name|dependencies|scripts)"'],
    "/appsettings.json": [rb'\A\s*\{[\s\S]*"(Logging|ConnectionStrings|AllowedHosts)"'],
    "/config.json": [JSON_START],
    "/config.yml": [rb"(?m)^[A-Za-z_][\w-]*:\s"],
    "/docker-compose.yml": [rb"(?m)^services:"],
    "/Dockerfile": [rb"(?m)^FROM\s"],
    "/.npmrc": [rb"(registry|_authToken|_auth)\s*="],
    "/.aws/credentials": [rb"aws_access_key_id"],
    "/.ssh/id_rsa": [rb"PRIVATE KEY"],
    "/settings.py": [rb"(SECRET_KEY|INSTALLED_APPS)"],
    "/.gitignore": [rb"(?m)^[\w./*!#-]+$"],
    "/actuator/env": [rb"propertySources"],
    "/actuator/health": [rb'"status"\s*:'],
    "/swagger.json": [rb'"swagger"\s*:', rb'"openapi"\s*:'],
    "/openapi.json": [rb'"openapi"\s*:'],
    "/metrics": [rb"(?m)^# (HELP|TYPE) "],
    "/server-info": [rb"Server Information", rb"Apache Server"],
    "/elmah.axd": [rb"Error Log for"],
    "/_profiler": [rb"Symfony Profiler"],
    "/telescope": [rb"Laravel Telescope"],
    "/horizon": [rb"Laravel Horizon"],
    "/crossdomain.xml": [rb"cross-domain-policy"],
    "/.well-known/security.txt": [rb"(?mi)^contact:"],
    "/index.php.bak": [PHP_SOURCE],
    "/config.php.bak": [PHP_SOURCE],
    "/wp-config.php.bak": [rb"DB_PASSWORD"],
    "/wp-config.php.old": [rb"DB_PASSWORD"],
    "/backup.sql": [SQL_DUMP],
    "/db.sql": [SQL_DUMP],
    "/dump.sql": [SQL_DUMP],
    "/database.sql": [SQL_DUMP],
    "/data.sql": [SQL_DUMP],
    "/backup.zip": [ZIP_MAGIC],
    "/site.zip": [ZIP_MAGIC],
    "/www.zip": [ZIP_MAGIC],
    "/web.zip": [ZIP_MAGIC],
    "/backup.tar.gz": [rb"\A\x1f\x8b"],
}
VALIDATORS = {key: [re.compile(p) for p in pats] for key, pats in VALIDATORS.items()}

CATEGORY_INFO = {
    "backup": ("high", "Backup or data dump is reachable",
               "Remove it from the web root and rotate any secrets it contains."),
    "vcs": ("high", "Version-control metadata is reachable",
            "Block VCS directories in the web server and keep them out of deployments."),
    "config": ("high", "Configuration or credentials file is reachable",
               "Move it outside the web root and rotate any exposed secrets."),
    "debug": ("medium", "Debug or diagnostics endpoint is reachable",
              "Disable it in production or restrict it to internal networks."),
    "admin": ("low", "Admin or login panel is reachable", "Restrict it by IP/VPN and enforce MFA."),
    "api-docs": ("low", "API documentation or endpoint is reachable",
                 "Require authentication or disable it in production."),
    "internal": ("low", "Internal or staging area is reachable",
                 "Remove it from the public site or put it behind authentication."),
}


def path_key(path: str) -> str:
    return path.rstrip("/") or "/"


PATH_CATEGORY = {path_key(p): cat for cat, paths in WORDLIST.items() for p in paths}
KEYWORD_CATEGORIES = [
    ("vcs", re.compile(r"/\.(git|svn|hg)(/|$)", re.I)),
    ("backup", re.compile(r"backup|\.bak$|\.old$|\.sql$|\.zip$|\.tar|\.gz$|\.7z$|\.rar$|dump", re.I)),
    ("config", re.compile(r"\.env|\.ini$|\.conf$|\.cfg$|\.pem$|\.key$|\.ya?ml$|\.htpasswd", re.I)),
    ("debug", re.compile(r"debug|trace|phpinfo|actuator|profiler|\.log$", re.I)),
    ("admin", re.compile(r"admin|login|dashboard|console|manager|panel", re.I)),
    ("internal", re.compile(r"internal|private|secret|staging|\bdev\b|test|beta|hidden", re.I)),
]


def classify_path(path: str) -> str | None:
    key = path_key(path)
    cat = PATH_CATEGORY.get(key)
    if cat:
        return cat
    for name, rx in KEYWORD_CATEGORIES:
        if rx.search(key):
            return name
    return None


def clean_path(raw: str) -> str | None:
    p = raw.split("#", 1)[0].split("?", 1)[0].strip()
    if not p.startswith("/"):
        return None
    p = re.sub(r"/{2,}", "/", p)
    if len(p) > 200 or "/../" in p or not VALID_PATH_RE.fullmatch(p):
        return None
    if p == "/":
        return p
    if len(p) < 3 or not re.search(r"[A-Za-z]", p) or p.lower().endswith(STATIC_SKIP):
        return None
    return p


def parse_robots(text: str) -> tuple[list[str], list[str]]:
    paths, sitemaps = [], []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key in ("disallow", "allow") and value:
            value = value.split("*")[0].split("$")[0]
            if value and value != "/":
                paths.append(value)
        elif key == "sitemap" and value:
            sitemaps.append(value)
    return paths, sitemaps


def fmt_size(n: int | None, exact: bool = True) -> str:
    if n is None:
        return "-"
    for unit, div in (("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= div:
            return f"{'' if exact else '>='}{n / div:.1f} {unit}"
    return f"{'' if exact else '>='}{n} B"


async def fetch_page(ip: str, port: int, host_header: str, tls: bool, sni: str | None, path: str,
                     timeout: float = 4.0, limit: int = PROBE_LIMIT) -> dict | None:
    try:
        if tls:
            r, w, _ = await tls_open(ip, port, sni, timeout)
        else:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except Exception:
        return None
    buf = b""
    try:
        w.write(http_request(host_header, quote(path, safe="/%~._-+,=:@"), "1.0"))
        await w.drain()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while len(buf) < limit + 8192:
            left = deadline - loop.time()
            if left <= 0:
                break
            chunk = await read_some(r, left, 16384)
            if not chunk:
                break
            buf += chunk
    except Exception:
        pass
    finally:
        await close_writer(w)
    resp = parse_raw_response(buf)
    if not resp:
        return None
    resp["truncated"] = len(resp["body"]) >= limit
    resp["body"] = resp["body"][:limit]
    return resp


class LinkParser(HTMLParser):
    LINK_ATTRS = {"a": "href", "area": "href", "iframe": "src", "frame": "src", "form": "action", "script": "src"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.comments: list[str] = []
        self.scripts: list[str] = []
        self.stack: list[tuple[str, bool]] = []
        self.in_inline_script = False
        self.script_buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        hidden = "hidden" in a or bool(HIDDEN_STYLE_RE.search(a.get("style", "")))
        if tag not in VOID_TAGS:
            self.stack.append((tag, hidden))
        inside = hidden or any(h for _, h in self.stack)
        attr = self.LINK_ATTRS.get(tag)
        if attr and a.get(attr):
            if tag == "script":
                source = "script"
            elif inside:
                source = "hidden-element"
            else:
                source = "form" if tag == "form" else "link"
            self.links.append((a[attr], source))
        for name in DATA_ATTRS:
            if a.get(name):
                self.links.append((a[name], "data-attr"))
        if tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\";\s]+)", a.get("content", ""), re.I)
            if m:
                self.links.append((m.group(1), "link"))
        if tag == "script" and not a.get("src"):
            self.in_inline_script = True
            self.script_buf = []

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break
        if tag == "script" and self.in_inline_script:
            self.scripts.append("".join(self.script_buf))
            self.in_inline_script = False

    def handle_data(self, data):
        if self.in_inline_script:
            self.script_buf.append(data)

    def handle_comment(self, data):
        self.comments.append(data)


def load_wordlist(path: str) -> list[str]:
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line if line.startswith("/") else "/" + line)
    return out


class SiteDiscovery:
    def __init__(self, ip: str, port: int, host: str, tls: bool, sni: str | None, depth: int = 2,
                 max_pages: int = 150, concurrency: int = 8, use_wordlist: bool = True, extra_paths=()):
        self.ip, self.port, self.host, self.tls, self.sni = ip, port, host, tls, sni
        self.scheme = "https" if tls else "http"
        shown = f"[{host}]" if ":" in host else host
        self.host_header = shown if port == (443 if tls else 80) else f"{shown}:{port}"
        self.depth, self.max_pages = depth, max_pages
        self.sem = asyncio.Semaphore(max(1, concurrency))
        self.use_wordlist = use_wordlist
        self.extra_paths = list(extra_paths)
        self.entries: dict[str, dict] = {}
        self.baseline: list[dict] = []
        self.requests = 0
        self.fetched = 0
        self.js_seen: set[str] = set()

    async def _get(self, path: str, limit: int):
        async with self.sem:
            self.requests += 1
            return await fetch_page(self.ip, self.port, self.host_header, self.tls, self.sni, path, limit=limit)

    def _resolve(self, raw: str, base: str = "/") -> str | None:
        raw = raw.strip()
        if raw.startswith("/") and not raw.startswith("//"):
            return clean_path(raw)
        shown = f"[{self.host}]" if ":" in self.host else self.host
        try:
            full = urljoin(f"{self.scheme}://{shown}:{self.port}{base}", raw)
            u = urlparse(full)
            uport = u.port or (443 if u.scheme == "https" else 80)
        except ValueError:
            return None
        if u.scheme not in ("http", "https") or (u.hostname or "").lower() != self.host.lower() or uport != self.port:
            return None
        return clean_path(u.path or "/")

    def _note(self, raw: str, source: str, base: str = "/") -> dict | None:
        target = self._resolve(raw, base)
        if target is None:
            return None
        key = path_key(target)
        entry = self.entries.get(key)
        if entry is None:
            entry = {"path": target, "sources": set(), "fetched": False, "resource": False, "status": None,
                     "size": None, "size_exact": True, "title": "", "location": "", "ctype": "",
                     "soft404": False}
            self.entries[key] = entry
        entry["sources"].add(source)
        return entry

    @staticmethod
    def _sig(resp: dict, path: str) -> dict:
        token = path.strip("/")
        body = resp["body"].replace(token.encode(), b"") if token else resp["body"]
        loc = resp["headers"].get("location", "")
        if token:
            loc = loc.replace(token, "")
        return {"status": resp["status"], "location": loc.rstrip("/"), "length": len(body),
                "truncated": resp["truncated"], "digest": hashlib.blake2b(body, digest_size=8).hexdigest()}

    def _soft404(self, resp: dict, path: str) -> bool:
        sig = self._sig(resp, path)
        for base in self.baseline:
            if sig["status"] != base["status"]:
                continue
            if 300 <= sig["status"] < 400:
                if sig["location"] == base["location"]:
                    return True
                continue
            if sig["status"] in (401, 403) or sig["digest"] == base["digest"]:
                return True
            if not (sig["truncated"] or base["truncated"]) \
                    and abs(sig["length"] - base["length"]) <= max(30, int(0.03 * base["length"])):
                return True
        return False

    def _record(self, entry: dict, resp: dict):
        headers = resp["headers"]
        entry["status"] = resp["status"]
        entry["ctype"] = headers.get("content-type", "").lower()
        entry["location"] = headers.get("location", "")
        length = headers.get("content-length", "")
        entry["size"] = int(length) if length.isdigit() else len(resp["body"])
        entry["size_exact"] = length.isdigit() or not resp["truncated"]
        if "html" in entry["ctype"]:
            entry["title"] = extract_title(resp["body"].decode("utf-8", errors="replace"))
        entry["soft404"] = self._soft404(resp, entry["path"])

    async def _baseline(self):
        for template in ("/{}", "/{}.php", "/{}/"):
            path = template.format(f"{random.getrandbits(48):012x}")
            resp = await self._get(path, PROBE_LIMIT)
            if resp:
                self.baseline.append(self._sig(resp, path))

    async def _seed(self):
        sitemaps: list[str] = []
        resp = await self._get("/robots.txt", PROBE_LIMIT)
        if resp and resp["status"] == 200 and b"<html" not in resp["body"][:1024].lower():
            paths, declared = parse_robots(resp["body"].decode("utf-8", errors="replace"))
            for p in paths:
                self._note(p, "robots")
            sitemaps = [self._resolve(u) for u in declared]
        queue = [s for s in sitemaps if s] or ["/sitemap.xml"]
        seen = set()
        while queue and len(seen) < 5:
            path = queue.pop(0)
            if path in seen:
                continue
            seen.add(path)
            resp = await self._get(path, CRAWL_LIMIT)
            if not resp or resp["status"] != 200:
                continue
            text = resp["body"].decode("utf-8", errors="replace")
            if "<loc" not in text.lower():
                continue
            for loc in SITEMAP_LOC_RE.findall(text):
                target = self._resolve(loc)
                if target and target.lower().endswith(".xml"):
                    queue.append(target)
                elif target:
                    self._note(loc, "sitemap")

    def _scan_js_text(self, text: str, base: str, hidden_page: bool):
        source = "hidden-chain" if hidden_page else "js"
        for m in JS_PATH_RE.finditer(text):
            self._note(m.group(1), source, base)
        for m in ABS_URL_RE.finditer(text):
            self._note(m.group(0).rstrip(".,;"), source, base)

    async def _scan_js(self, entry: dict, hidden_page: bool):
        resp = await self._get(entry["path"], CRAWL_LIMIT)
        entry["fetched"] = True
        if resp and resp["status"] == 200:
            self._scan_js_text(resp["body"].decode("utf-8", errors="replace"), entry["path"], hidden_page)

    async def _parse_html(self, entry: dict, text: str):
        parser = LinkParser()
        try:
            parser.feed(text)
            parser.close()
        except Exception:
            pass
        hidden_page = not (entry["sources"] & VISIBLE_SOURCES)
        base = entry["path"]
        scripts = []
        for raw, source in parser.links:
            if source == "script":
                e = self._note(raw, "script", base)
                if e is not None:
                    e["resource"] = True
                    if not e["fetched"] and e["path"] not in self.js_seen and len(self.js_seen) < MAX_JS_FILES:
                        self.js_seen.add(e["path"])
                        scripts.append(e)
            else:
                self._note(raw, "hidden-chain" if hidden_page else source, base)
        for comment in parser.comments:
            source = "hidden-chain" if hidden_page else "comment"
            for m in COMMENT_PATH_RE.finditer(comment):
                self._note(m.group(1), source, base)
            for m in ABS_URL_RE.finditer(comment):
                self._note(m.group(0).rstrip(".,;"), source, base)
        for script in parser.scripts:
            self._scan_js_text(script, base, hidden_page)
        if scripts:
            await asyncio.gather(*(self._scan_js(e, hidden_page) for e in scripts))

    async def _visit(self, entry: dict, level: int):
        resp = await self._get(entry["path"], CRAWL_LIMIT)
        entry["fetched"] = True
        self.fetched += 1
        if not resp:
            return
        self._record(entry, resp)
        if level >= self.depth or resp["status"] != 200:
            return
        body = resp["body"]
        if "html" in entry["ctype"] or (not entry["ctype"] and b"<html" in body[:2048].lower()):
            await self._parse_html(entry, body.decode("utf-8", errors="replace"))

    async def _probe(self, path: str):
        resp = await self._get(path, PROBE_LIMIT)
        if not resp:
            return
        validator_key = path_key(path)
        final = path
        if resp["status"] in (301, 302, 307, 308):
            target = self._resolve(resp["headers"].get("location", ""), path)
            if target and target != path and path_key(target) == path_key(path):
                follow = await self._get(target, PROBE_LIMIT)
                if follow:
                    resp, final = follow, target
        if resp["status"] not in EXIST_STATUSES:
            return
        patterns = VALIDATORS.get(validator_key)
        if patterns and resp["status"] == 200 and not any(p.search(resp["body"]) for p in patterns):
            return
        entry = self._note(final, "wordlist")
        if entry is not None:
            self._record(entry, resp)
            entry["fetched"] = True

    def _pages(self) -> list[dict]:
        out = []
        for key, e in self.entries.items():
            if e["resource"] or key == "/" or e["status"] not in EXIST_STATUSES:
                continue
            hidden = not (e["sources"] & VISIBLE_SOURCES)
            if hidden and e["soft404"]:
                continue
            category = classify_path(e["path"])
            severity = CATEGORY_INFO[category][0] if category and hidden and e["status"] == 200 else None
            out.append({
                "path": e["path"], "url": f"{self.scheme}://{self.host_header}{e['path']}", "status": e["status"],
                "size": e["size"], "size_exact": e["size_exact"], "title": e["title"],
                "location": e["location"] if 300 <= e["status"] < 400 else "",
                "sources": sorted(e["sources"]), "hidden": hidden, "category": category, "severity": severity,
            })
        out.sort(key=lambda p: (not p["hidden"], -SEV_ORDER.get(p["severity"] or "info", 0), p["path"]))
        return out

    async def run(self) -> dict:
        await self._baseline()
        self._note("/", "root")
        await self._seed()
        for level in range(self.depth + 1):
            frontier = [e for e in self.entries.values() if not e["fetched"] and not e["resource"]]
            frontier.sort(key=lambda e: not (e["sources"] & VISIBLE_SOURCES))
            batch = frontier[:max(0, self.max_pages - self.fetched)]
            if not batch:
                break
            await asyncio.gather(*(self._visit(e, level) for e in batch))
        probed = 0
        if self.use_wordlist:
            seen = set(self.entries)
            paths = [p for cat in WORDLIST.values() for p in cat] + self.extra_paths
            todo = []
            for p in paths:
                if path_key(p) not in seen:
                    seen.add(path_key(p))
                    todo.append(p)
            probed = len(todo)
            await asyncio.gather(*(self._probe(p) for p in todo))
        return {"ip": self.ip, "port": self.port, "scheme": self.scheme, "crawled": self.fetched,
                "probed": probed, "requests": self.requests, "pages": self._pages()}


async def discover_all(ports: list[dict], args, host: str, sni: str | None, live: bool) -> list[dict]:
    extra = load_wordlist(args.wordlist) if args.wordlist else []
    results, seen = [], set()
    for p in ports:
        if not p.get("http") or p["port"] in seen:
            continue
        seen.add(p["port"])
        if live:
            print(f"  Discovering hidden pages on {host}:{p['port']} ...", flush=True)
        site = SiteDiscovery(p["ip"], p["port"], host, p["service"] == "https", sni, args.discover_depth,
                             args.discover_max_pages, args.discover_concurrency, not args.no_wordlist, extra)
        results.append(await site.run())
    return results


def discovery_findings(discovery: list[dict]) -> list[dict]:
    out = []
    for site in discovery:
        for p in site["pages"]:
            if not p["hidden"] or not p["severity"]:
                continue
            _, desc, fix = CATEGORY_INFO[p["category"]]
            out.append(_finding(p["severity"], site["port"], f"Hidden path exposed: {p['path']}",
                                f"{desc}. HTTP {p['status']}, found via {', '.join(p['sources'])}.", fix,
                                ip=site["ip"]))
    return out


def hidden_keys(scan: dict) -> set[tuple[int, str]]:
    return {(site["port"], p["path"]) for site in scan.get("discovery", []) for p in site["pages"] if p["hidden"]}


STATUS_COLOR = {2: "32", 3: "36", 4: "33"}


def print_discovery(discovery: list[dict]):
    print(paint("\n  Hidden pages", "1"))
    for site in discovery:
        hidden = [p for p in site["pages"] if p["hidden"]]
        linked = len(site["pages"]) - len(hidden)
        print(f"    {site['ip']}:{site['port']} ({site['scheme']}): {site['crawled']} pages crawled, "
              f"{site['probed']} paths probed, {paint(len(hidden), '1;32')} hidden found, {linked} linked")
        for p in hidden:
            status = paint(p["status"], STATUS_COLOR.get(p["status"] // 100, "0"))
            detail = f"-> {p['location']}" if p["location"] else (f"\"{p['title'][:28]}\"" if p["title"] else "")
            tag = f" {sev_tag(p['severity'])}" if p["severity"] else ""
            print(f"      {status}  {p['path']:<30} {fmt_size(p['size'], p['size_exact']):>9}  {detail:<32}"
                  f"[{', '.join(p['sources'])}]{tag}")
        if not hidden:
            print("      No hidden pages found.")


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
    discovery = await discover_all(all_ports, args, host, sni, live) if args.discover else []
    findings = analyze(all_ports, sni is not None, discovery)
    score, grade = score_and_grade(findings)
    return {
        "tool": "GrubPorts", "version": VERSION, "target": args.target, "host": host,
        "started": started, "duration_s": round(time.perf_counter() - t0, 2),
        "hosts": [{k: v for k, v in r.items() if k != "ports"} for r in ip_results],
        "ports": all_ports, "discovery": discovery, "cdn": detect_cdn(all_ports),
        "findings": findings, "score": score, "grade": grade,
    }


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
    if scan.get("discovery"):
        print_discovery(scan["discovery"])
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
    hidden_html = ""
    for site in scan.get("discovery", []):
        pages = [p for p in site["pages"] if p["hidden"]]
        drows = "".join(
            f"<tr><td>{p['status']}</td><td><b>{e(p['path'])}</b></td><td>{e(fmt_size(p['size'], p['size_exact']))}</td>"
            f"<td>{e(p['title'] or p['location'])}</td><td>{e(', '.join(p['sources']))}</td>"
            f"<td>{SEV_LABEL[p['severity']] if p['severity'] else ''}</td></tr>" for p in pages
        ) or "<tr><td colspan=6>No hidden pages found</td></tr>"
        hidden_html += (f"<h2>Hidden pages - {e(site['ip'])}:{site['port']}</h2>"
                        f"<p class='mut'>{site['crawled']} pages crawled, {site['probed']} paths probed, "
                        f"{len(site['pages']) - len(pages)} linked pages</p>"
                        "<table><tr><th>Status</th><th>Path</th><th>Size</th><th>Title / redirect</th>"
                        f"<th>Found via</th><th>Risk</th></tr>{drows}</table>")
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
{hidden_html}
<h2>Findings</h2>{finds}
</body></html>"""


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
    ap.add_argument("--discover", action="store_true",
                    help="find hidden pages: crawl links, robots.txt, sitemaps, comments, hidden elements and JS, "
                         "then probe common paths")
    ap.add_argument("--discover-depth", type=int, default=2, help="crawl depth in clicks from the home page (default 2)")
    ap.add_argument("--discover-max-pages", type=int, default=150, help="max pages to fetch per web port (default 150)")
    ap.add_argument("--discover-concurrency", type=int, default=8, help="parallel HTTP requests per web port (default 8)")
    ap.add_argument("--wordlist", metavar="FILE", help="extra paths to probe during --discover, one per line")
    ap.add_argument("--no-wordlist", action="store_true", help="with --discover: only follow links, do not probe common paths")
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
        if args.discover and args.no_detect:
            raise ValueError("--discover needs service detection; remove --no-detect")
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
