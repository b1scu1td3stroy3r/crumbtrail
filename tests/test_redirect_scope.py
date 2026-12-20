"""Redirects must never take crumbtrail to a host outside the scope."""

import shutil
import socket
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path

import aiohttp
from aiohttp import web
from aiohttp.abc import AbstractResolver

from crumbtrail.active import discover_params
from crumbtrail.http import OutOfScope, scoped_get
from crumbtrail.scope import Scope
from crumbtrail.triage import _http_pass

SCOPE = Scope.from_lists(["*.example.com"], ["blog.example.com"])
ROUTES = {
    "out.example.com": "https://evil.test/",
    "excluded.example.com": "https://blog.example.com/",
    "schemeless.example.com": "//evil.test/",
    "userinfo.example.com": "https://app.example.com@evil.test/",
    "suffix.example.com": "https://app.example.com.evil.test/",
    "chain.example.com": "https://out.example.com/",
    "in.example.com": "https://app.example.com/",
    "relative.example.com": "/landing",
    "loop.example.com": "https://loop.example.com/",
    "js.example.com": "javascript:alert(1)",
}


class _Loopback(AbstractResolver):
    """Sends every hostname to the test server, so nothing leaves this machine."""

    def __init__(self, port):
        self.port, self.resolved = port, []

    async def resolve(self, host, port=0, family=socket.AF_INET):
        self.resolved.append(host)
        return [{"hostname": host, "host": "127.0.0.1", "port": self.port,
                 "family": socket.AF_INET, "proto": 0, "flags": 0}]

    async def close(self):
        pass


@unittest.skipUnless(shutil.which("openssl"), "needs openssl for a throwaway certificate")
class RedirectScope(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.hits = []

        async def handler(request):
            self.hits.append(request.host)
            if request.host in ROUTES and request.path == "/":
                return web.Response(status=302, headers={"Location": ROUTES[request.host]})
            return web.Response(text="landed " + request.query_string, headers={"X-Host": request.host})

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        key, cert = Path(tmp.name, "k.pem"), Path(tmp.name, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=test", "-keyout", key, "-out", cert], check=True, capture_output=True)
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(cert, key)

        app = web.Application()
        app.router.add_get("/{tail:.*}", handler)
        runner = web.AppRunner(app)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ctx)
        await site.start()
        self.resolver = _Loopback(site._server.sockets[0].getsockname()[1])
        self.session = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=False, resolver=self.resolver))
        self.addAsyncCleanup(self.session.close)

    def assertStayedInScope(self):
        for host in {*self.hits, *self.resolver.resolved}:
            self.assertTrue(SCOPE.in_scope(host), f"contacted {host}")

    async def test_triage_stops_at_the_scope_edge(self):
        for host, blocked in [("out", "evil.test"), ("excluded", "blog.example.com"),
                              ("schemeless", "evil.test"), ("userinfo", "evil.test"),
                              ("suffix", "app.example.com.evil.test"), ("chain", "evil.test")]:
            with self.subTest(host):
                t = await _http_pass(self.session, f"{host}.example.com", SCOPE)
                self.assertEqual((t.status, t.redirect_blocked), (302, blocked))
                self.assertStayedInScope()

    async def test_triage_follows_in_scope_redirects(self):
        for host, final in [("in", "app.example.com"), ("relative", "relative.example.com")]:
            with self.subTest(host):
                t = await _http_pass(self.session, f"{host}.example.com", SCOPE)
                self.assertEqual((t.status, t.headers["x-host"]), (200, final))
                self.assertIsNone(t.redirect_blocked)

    async def test_odd_redirects_end_quietly(self):
        for host in ("loop", "js"):
            with self.subTest(host):
                t = await _http_pass(self.session, f"{host}.example.com", SCOPE)
                self.assertEqual(t.status, 302)

    async def test_active_stage_stays_in_scope(self):
        await discover_params(self.session, "out.example.com", SCOPE, ["q", "id"])
        self.assertEqual(self.hits, ["out.example.com"])
        self.assertStayedInScope()

    async def test_active_stage_still_finds_reflection(self):
        pf = await discover_params(self.session, "app.example.com", SCOPE, ["q"])
        self.assertTrue(pf.echoes_arbitrary)

    async def test_out_of_scope_start_sends_nothing(self):
        with self.assertRaises(OutOfScope):
            async with scoped_get(self.session, "https://evil.test/", SCOPE):
                pass
        self.assertEqual(self.resolver.resolved, [])


if __name__ == "__main__":
    unittest.main()
