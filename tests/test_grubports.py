import asyncio
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import grubports as gp


async def serve(handler, ssl_ctx=None):
    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=ssl_ctx)
    return server, server.sockets[0].getsockname()[1]


async def ssh_handler(r, w):
    w.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu\r\n")
    await w.drain()
    w.close()


async def redis_handler(r, w):
    data = await r.read(100)
    if data.startswith(b"PING"):
        w.write(b"+PONG\r\n")
    else:
        w.write(b"-ERR unknown command\r\n")
    await w.drain()
    w.close()


async def http_handler(r, w):
    await r.readuntil(b"\r\n\r\n")
    body = b"<html><title>Hello  Test</title></html>"
    w.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nX-Powered-By: PHP/7.4\r\n"
            b"CF-RAY: abc\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    await w.drain()
    w.close()


def make_args(ports, **kw):
    ns = dict(target="127.0.0.1", port_list=ports, ipv6=False, max_ips=4, timeout=1.0, concurrency=100,
              no_detect=False, web_checks=False, no_rdns=True, discover=False, discover_depth=2,
              discover_max_pages=100, discover_concurrency=8, wordlist=None, no_wordlist=False)
    ns.update(kw)
    return SimpleNamespace(**ns)


class ParsingTests(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(gp.parse_ports("80,22,8000-8002"), [22, 80, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            gp.parse_ports("0")
        with self.assertRaises(ValueError):
            gp.parse_ports("70000")

    def test_normalize_target(self):
        self.assertEqual(gp.normalize_target("https://example.com:8443/path"), ("example.com", 8443))
        self.assertEqual(gp.normalize_target("example.com"), ("example.com", None))
        self.assertEqual(gp.normalize_target("10.0.0.1"), ("10.0.0.1", None))

    def test_classify(self):
        self.assertEqual(gp.classify(b"SSH-2.0-OpenSSH_9.6\r\n", 22)["product"], "OpenSSH 9.6")
        self.assertEqual(gp.classify(b"+PONG\r\n", 6379)["redis_auth"], "none")
        self.assertEqual(gp.classify(b"-NOAUTH Authentication required.\r\n", 6379)["redis_auth"], "required")
        self.assertEqual(gp.classify(b"220 mail.example.com ESMTP Postfix\r\n", 25)["service"], "smtp")
        self.assertEqual(gp.classify(b"VERSION 1.6.9\r\n", 11211)["service"], "memcached")
        self.assertTrue(gp.classify(b"\x15\x03\x01\x00\x02\x02\x46", 8444).get("tls_hint"))
        mysql = b"\x4a\x00\x00\x00\x0a8.0.33\x00" + b"\x00" * 20
        self.assertEqual(gp.classify(mysql, 3306)["service"], "mysql")


class ScoringTests(unittest.TestCase):
    def test_grade(self):
        self.assertEqual(gp.score_and_grade([])[1], "A")
        f = [gp._finding("critical", 6379, "x", "y")]
        self.assertEqual(gp.score_and_grade(f), (35, "D"))
        f += [gp._finding("high", 1, "a", "b")] * 2
        self.assertEqual(gp.score_and_grade(f)[1], "F")

    def test_firewall_profile(self):
        self.assertIn("DROP", gp.firewall_profile(0, 99, 1))
        self.assertIn("RST", gp.firewall_profile(99, 0, 1))

    def test_diff(self):
        old = {"ports": [{"port": 22, "service": "ssh", "product": "OpenSSH 8"}], "findings": [], "score": 0}
        new = {"ports": [{"port": 22, "service": "ssh", "product": "OpenSSH 9"},
                         {"port": 6379, "service": "redis"}], "findings": [], "score": 35}
        d = gp.diff_scans(old, new)
        self.assertEqual(d["opened"], [6379])
        self.assertEqual(d["closed"], [])
        self.assertEqual(d["changed"][0]["port"], 22)
        self.assertTrue(gp.diff_has_changes(d))
        self.assertFalse(gp.diff_has_changes(gp.diff_scans(old, old)))


class ScanTests(unittest.IsolatedAsyncioTestCase):
    async def test_end_to_end(self):
        ssh, p_ssh = await serve(ssh_handler)
        redis, p_redis = await serve(redis_handler)
        web, p_web = await serve(http_handler)
        tmp, p_closed = await serve(ssh_handler)
        tmp.close()
        await tmp.wait_closed()
        try:
            args = make_args([p_ssh, p_redis, p_web, p_closed])
            scan = await gp.scan_target(args)
        finally:
            for s in (ssh, redis, web):
                s.close()
        by_port = {p["port"]: p for p in scan["ports"]}
        self.assertEqual(set(by_port), {p_ssh, p_redis, p_web})
        self.assertEqual(by_port[p_ssh]["service"], "ssh")
        self.assertEqual(by_port[p_ssh]["product"], "OpenSSH 8.9p1 Ubuntu")
        self.assertEqual(by_port[p_redis]["service"], "redis")
        self.assertEqual(by_port[p_redis]["redis_auth"], "none")
        web_p = by_port[p_web]
        self.assertEqual(web_p["service"], "http")
        self.assertEqual(web_p["http"]["title"], "Hello Test")
        self.assertEqual(web_p["http"]["server"], "nginx/1.18.0")
        self.assertEqual(scan["cdn"], ["Cloudflare"])
        titles = {f["title"] for f in scan["findings"]}
        self.assertIn("Redis without a password", titles)
        self.assertIn("Server header discloses the version", titles)
        st = scan["hosts"][0]["stats"]
        self.assertEqual((st["open"], st["closed"]), (3, 1))
        self.assertEqual(scan["grade"], "D")
        self.assertIn("GrubPorts", gp.render_html(scan))

    async def test_no_detect(self):
        ssh, p = await serve(ssh_handler)
        try:
            scan = await gp.scan_target(make_args([p], no_detect=True))
        finally:
            ssh.close()
        self.assertEqual(scan["ports"][0]["confidence"], "port")

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required")
    async def test_tls_self_signed(self):
        with tempfile.TemporaryDirectory() as d:
            crt, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                            "-days", "10", "-subj", "/CN=localhost"], check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(crt, key)
        srv, port = await serve(http_handler, ctx)
        try:
            scan = await gp.scan_target(make_args([port]))
        finally:
            srv.close()
        p = scan["ports"][0]
        self.assertEqual(p["service"], "https")
        self.assertTrue(p["tls"]["self_signed"])
        self.assertIn(p["tls"]["days_left"], (9, 10))
        titles = {f["title"] for f in scan["findings"]}
        self.assertIn("Self-signed certificate", titles)
        self.assertIn("Certificate expires soon", titles)


def html_page(title, body=""):
    return f"<html><head><title>{title}</title></head><body>{body}</body></html>".encode()


SITE_HOME = html_page("Home", """
<a href="/about">About</a> <a href="https://elsewhere.example/x">ext</a>
<div hidden><a href="/hidden-attr-page">x</a></div>
<p style="visibility: hidden"><a href="/staging-login">staff</a></p>
<!-- TODO remove /old-admin/ soon -->
<script src="/static/app.js"></script>
<script>var u = "/inline/endpoint";</script>
""")

SITE_ROUTES = {
    "/": (200, "text/html", SITE_HOME),
    "/about": (200, "text/html", html_page("About", '<a href="/team">team</a>')),
    "/team": (200, "text/html", html_page("Team")),
    "/hidden-attr-page": (200, "text/html", html_page("Hidden attr")),
    "/staging-login": (200, "text/html", html_page("Staging")),
    "/old-admin/": (200, "text/html", html_page("Old Admin")),
    "/inline/endpoint": (200, "application/json", b"{}"),
    "/static/app.js": (200, "application/javascript", b'fetch("/api/internal/users")'),
    "/api/internal/users": (401, "application/json", b'{"error":"auth"}'),
    "/robots.txt": (200, "text/plain", b"User-agent: *\nDisallow: /private/\nDisallow: /backup.zip\n"),
    "/private/": (403, "text/html", html_page("Forbidden")),
    "/backup.zip": (200, "application/zip", b"PK\x03\x04" + b"\x00" * 100),
    "/admin": (200, "text/html", html_page("Admin Login")),
    "/.git/config": (200, "text/plain", b"[core]\n"),
    "/backup.sql": (200, "application/sql", b"-- mysqldump\nCREATE TABLE users (id int);\n"),
    "/db.sql": (200, "text/html", html_page("Oops", "<p>this is not a dump</p>")),
}


def site_handler(routes, default=None):
    async def handler(r, w):
        head = await r.readuntil(b"\r\n\r\n")
        path = head.split(b" ", 2)[1].decode().split("?")[0]
        status, ctype, body = routes.get(path) or (default(path) if default else None) or (404, "text/html", html_page("Not Found"))
        reason = {200: "OK", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found"}[status]
        w.write(f"HTTP/1.0 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        await w.drain()
        w.close()
    return handler


class DiscoveryUnitTests(unittest.TestCase):
    def test_parse_robots(self):
        text = "User-agent: *\nDisallow: /private/ # secret\nAllow: /\nDisallow: /tmp*\nSitemap: http://x/s.xml\n"
        self.assertEqual(gp.parse_robots(text), (["/private/", "/tmp"], ["http://x/s.xml"]))

    def test_link_parser_hidden_and_comments(self):
        parser = gp.LinkParser()
        parser.feed(SITE_HOME.decode())
        links = dict(parser.links)
        self.assertEqual(links["/about"], "link")
        self.assertEqual(links["/hidden-attr-page"], "hidden-element")
        self.assertEqual(links["/staging-login"], "hidden-element")
        self.assertEqual(links["/static/app.js"], "script")
        self.assertIn("/old-admin/", parser.comments[0])
        self.assertIn("/inline/endpoint", parser.scripts[0])

    def test_clean_path(self):
        self.assertEqual(gp.clean_path("/admin/login?next=/x#top"), "/admin/login")
        self.assertIsNone(gp.clean_path("/static/logo.png"))
        self.assertIsNone(gp.clean_path("/g"))
        self.assertIsNone(gp.clean_path("relative/path"))
        self.assertIsNone(gp.clean_path("/a/../etc/passwd"))

    def test_classify_path(self):
        self.assertEqual(gp.classify_path("/backup.zip"), "backup")
        self.assertEqual(gp.classify_path("/.git/config"), "vcs")
        self.assertEqual(gp.classify_path("/staging-login"), "admin")
        self.assertEqual(gp.classify_path("/team"), None)

    def test_resolve_same_origin_only(self):
        d = gp.SiteDiscovery("127.0.0.1", 8080, "example.com", False, None)
        self.assertEqual(d._resolve("/a/b", "/"), "/a/b")
        self.assertEqual(d._resolve("page", "/dir/"), "/dir/page")
        self.assertEqual(d._resolve("http://example.com:8080/x/y", "/"), "/x/y")
        self.assertIsNone(d._resolve("http://other.com:8080/x/y", "/"))
        self.assertIsNone(d._resolve("http://example.com:9090/x/y", "/"))
        self.assertIsNone(d._resolve("mailto:a@b.com", "/"))

    def test_hidden_diff(self):
        old = {"ports": [], "findings": [], "discovery": [{"port": 80, "pages": [{"path": "/a", "hidden": True}]}]}
        new = {"ports": [], "findings": [], "discovery": [{"port": 80, "pages": [
            {"path": "/a", "hidden": True}, {"path": "/b", "hidden": True}, {"path": "/c", "hidden": False}]}]}
        d = gp.diff_scans(old, new)
        self.assertEqual(d["new_hidden"], [(80, "/b")])
        self.assertTrue(gp.diff_has_changes(d))


class DiscoveryScanTests(unittest.IsolatedAsyncioTestCase):
    async def test_finds_hidden_pages_by_every_source(self):
        srv, port = await serve(site_handler(SITE_ROUTES))
        try:
            scan = await gp.scan_target(make_args([port], discover=True))
        finally:
            srv.close()
        site = scan["discovery"][0]
        hidden = {p["path"]: set(p["sources"]) for p in site["pages"] if p["hidden"]}
        self.assertEqual(hidden, {
            "/hidden-attr-page": {"hidden-element"},
            "/staging-login": {"hidden-element"},
            "/old-admin/": {"comment"},
            "/inline/endpoint": {"js"},
            "/api/internal/users": {"js"},
            "/private/": {"robots"},
            "/backup.zip": {"robots"},
            "/admin": {"wordlist"},
            "/.git/config": {"wordlist"},
            "/backup.sql": {"wordlist"},
        })
        self.assertNotIn("/db.sql", {p["path"] for p in site["pages"]})
        linked = {p["path"] for p in site["pages"] if not p["hidden"]}
        self.assertEqual(linked, {"/about", "/team"})
        statuses = {p["path"]: p["status"] for p in site["pages"]}
        self.assertEqual((statuses["/private/"], statuses["/api/internal/users"]), (403, 401))
        titles = {f["title"] for f in scan["findings"]}
        self.assertIn("Hidden path exposed: /backup.zip", titles)
        self.assertIn("Hidden path exposed: /.git/config", titles)
        self.assertNotIn("Hidden path exposed: /private/", titles)
        self.assertIn("Hidden pages", gp.render_html(scan).replace("Hidden pages -", "Hidden pages"))

    async def test_no_wordlist_only_follows_links(self):
        srv, port = await serve(site_handler(SITE_ROUTES))
        try:
            scan = await gp.scan_target(make_args([port], discover=True, no_wordlist=True))
        finally:
            srv.close()
        paths = {p["path"] for p in scan["discovery"][0]["pages"] if p["hidden"]}
        self.assertNotIn("/admin", paths)
        self.assertNotIn("/.git/config", paths)
        self.assertIn("/old-admin/", paths)

    async def test_catch_all_spa_gives_no_false_positives(self):
        def echo(path):
            return 200, "text/html", html_page("App", f"<div id=root>route {path}</div>")

        srv, port = await serve(site_handler({}, default=echo))
        try:
            scan = await gp.scan_target(make_args([port], discover=True))
        finally:
            srv.close()
        hidden = [p["path"] for p in scan["discovery"][0]["pages"] if p["hidden"]]
        self.assertEqual(hidden, [])

    async def test_validator_rejects_html_pretending_to_be_git(self):
        def catch_all(path):
            return 200, "text/html", html_page("Welcome " + path.strip("/")[:3], "<p>different</p>" * (hash(path) % 50 + 1))

        srv, port = await serve(site_handler({}, default=catch_all))
        try:
            scan = await gp.scan_target(make_args([port], discover=True))
        finally:
            srv.close()
        paths = {p["path"] for p in scan["discovery"][0]["pages"]}
        self.assertNotIn("/.git/config", paths)


class AdaptiveScannerTests(unittest.IsolatedAsyncioTestCase):
    async def test_retry_recovers_slow_ports_and_timeout_adapts(self):
        slow = {5001, 5002}
        calls = []

        async def fake_probe(ip, port, timeout):
            calls.append((port, timeout))
            if port in slow:
                if timeout < 0.6:
                    await asyncio.sleep(timeout)
                    return "filtered", None, None
                await asyncio.sleep(0.6)
                return "open", 0.6, None
            await asyncio.sleep(0.001)
            return "closed", 0.001, None

        ports = list(range(4000, 4100)) + sorted(slow)
        real, real_shuffle = gp.tcp_probe, gp.random.shuffle
        gp.tcp_probe = fake_probe
        gp.random.shuffle = lambda x: None
        try:
            sc = gp.PortScanner("127.0.0.1", ports, max_timeout=1.0, max_conc=1)
            states = await sc.run()
        finally:
            gp.tcp_probe, gp.random.shuffle = real, real_shuffle
        self.assertEqual({p for p, s in states.items() if s == "open"}, slow)
        self.assertEqual(sc.retried, 2)
        self.assertLess(sc.timeout(), 1.0)
        self.assertTrue(any(t == 1.0 for p, t in calls if p in slow))

    async def test_fully_filtered_host_skips_retry(self):
        async def drop(ip, port, timeout):
            await asyncio.sleep(0.001)
            return "filtered", None, None

        real = gp.tcp_probe
        gp.tcp_probe = drop
        try:
            sc = gp.PortScanner("127.0.0.1", list(range(1, 201)), max_timeout=0.5, max_conc=100)
            states = await sc.run()
        finally:
            gp.tcp_probe = real
        self.assertEqual(sc.retried, 0)
        self.assertTrue(all(v == "filtered" for v in states.values()))


if __name__ == "__main__":
    unittest.main()
