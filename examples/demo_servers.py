#!/usr/bin/env python3
import asyncio
import os
import shutil
import ssl
import subprocess
import tempfile


async def ssh(r, w):
    w.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n")
    await w.drain()
    w.close()


async def redis(r, w):
    data = await r.read(100)
    w.write(b"+PONG\r\n" if data.startswith(b"PING") else b"-ERR unknown command\r\n")
    await w.drain()
    w.close()


def page(title, body=""):
    return f"<html><head><title>{title}</title></head><body>{body}</body></html>".encode()


HOME = page("Acme Shop", """
<nav><a href="/products">Products</a> <a href="/about">About</a></nav>
<div style="display:none"><a href="/staging-login">Staff only</a></div>
<!-- TODO: remove /old-admin/ before launch -->
<script src="/static/app.js"></script>
""")

SHOP_ROUTES = {
    "/": (200, "text/html", HOME),
    "/products": (200, "text/html", page("Products")),
    "/about": (200, "text/html", page("About us")),
    "/static/app.js": (200, "application/javascript",
                       b'fetch("/api/internal/users"); const csv = "/internal/export.csv";'),
    "/robots.txt": (200, "text/plain",
                    b"User-agent: *\nDisallow: /private/\nDisallow: /backup.zip\n"
                    b"Sitemap: http://127.0.0.1:8080/sitemap.xml\n"),
    "/sitemap.xml": (200, "application/xml",
                     b"<urlset><url><loc>http://127.0.0.1:8080/</loc></url>"
                     b"<url><loc>http://127.0.0.1:8080/products</loc></url></urlset>"),
    "/admin": (200, "text/html", page("Admin Login")),
    "/old-admin/": (200, "text/html", page("Old Admin")),
    "/staging-login": (200, "text/html", page("Staging Login")),
    "/private/": (403, "text/html", page("Forbidden")),
    "/backup.zip": (200, "application/zip", b"PK\x03\x04" + b"\x00" * 2048),
    "/api/internal/users": (401, "application/json", b'{"error":"unauthorized"}'),
    "/internal/export.csv": (403, "text/plain", b"forbidden"),
    "/.env": (200, "text/plain", b"APP_ENV=production\nDB_PASSWORD=not-a-real-password\n"),
    "/.git/config": (200, "text/plain", b"[core]\n\trepositoryformatversion = 0\n"),
}


def make_http(server_header, routes):
    async def handler(r, w):
        head = await r.readuntil(b"\r\n\r\n")
        path = head.split(b" ", 2)[1].decode().split("?")[0]
        status, ctype, body = routes.get(path, (404, "text/html", page("Not Found")))
        reason = {200: "OK", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found"}[status]
        w.write(f"HTTP/1.1 {status} {reason}\r\nServer: ".encode() + server_header
                + f"\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body)
        await w.drain()
        w.close()
    return handler


def self_signed_context(tmp):
    crt, key = os.path.join(tmp, "crt.pem"), os.path.join(tmp, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                    "-days", "20", "-subj", "/CN=demo.local"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    return ctx


async def main():
    await asyncio.start_server(ssh, "127.0.0.1", 2222)
    await asyncio.start_server(redis, "127.0.0.1", 6379)
    await asyncio.start_server(make_http(b"Apache/2.4.41 (Ubuntu)", SHOP_ROUTES), "127.0.0.1", 8080)
    if shutil.which("openssl"):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self_signed_context(tmp)
        await asyncio.start_server(make_http(b"nginx/1.18.0", {"/": SHOP_ROUTES["/"]}), "127.0.0.1", 8443, ssl=ctx)
    print("Demo services are up on 127.0.0.1 (ports 2222, 6379, 8080, 8443). Ctrl+C to stop.", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
