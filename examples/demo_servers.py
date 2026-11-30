#!/usr/bin/env python3
"""Spin up deliberately sloppy fake services on 127.0.0.1 so you can try GrubPorts safely.

    python3 examples/demo_servers.py          # leave it running in one terminal
    python3 grubports.py 127.0.0.1 --web-checks   # scan it from another

Services (all fake, nothing real is exposed):
    2222  SSH banner
    6379  Redis that answers PING without a password
    8080  Apache 2.4.41 that serves a /.env file
    8443  HTTPS with a self-signed certificate (needs the `openssl` CLI; skipped if missing)
"""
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


def make_http(server_header):
    async def handler(r, w):
        head = await r.readuntil(b"\r\n\r\n")
        path = head.split(b" ", 2)[1]
        if path == b"/.env":
            body = b"APP_ENV=production\nDB_PASSWORD=not-a-real-password\n"
        else:
            body = b"<html><head><title>Acme Shop</title></head><body>Hello</body></html>"
        w.write(b"HTTP/1.1 200 OK\r\nServer: " + server_header + b"\r\nContent-Length: "
                + str(len(body)).encode() + b"\r\n\r\n" + body)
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
    await asyncio.start_server(make_http(b"Apache/2.4.41 (Ubuntu)"), "127.0.0.1", 8080)
    if shutil.which("openssl"):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self_signed_context(tmp)
        await asyncio.start_server(make_http(b"nginx/1.18.0"), "127.0.0.1", 8443, ssl=ctx)
    print("Demo services are up on 127.0.0.1 (ports 2222, 6379, 8080, 8443). Ctrl+C to stop.", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
