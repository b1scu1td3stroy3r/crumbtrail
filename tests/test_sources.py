"""Tests for the Subfinder and Wayback sources. Nothing here leaves the machine."""

import asyncio
import unittest
from unittest import mock

from aiohttp import web

from crumbtrail import orchestrator
from crumbtrail.active import COMMON_PARAMS
from crumbtrail.enumerate import LiveHost
from crumbtrail.scope import Scope
from crumbtrail.sources import fetch_wayback, parse_subfinder, parse_urls, wayback_queries


class Subfinder(unittest.TestCase):
    def test_plain_and_json_lines(self):
        lines = ["a.example.com\n", "", "B.Example.com.", "*.c.example.com",
                 '{"host":"d.example.com","source":"crtsh"}', "{broken", "not a host", "[INF] done"]
        self.assertEqual(parse_subfinder(lines),
                         {"a.example.com", "b.example.com", "c.example.com", "d.example.com"})


class Urls(unittest.TestCase):
    def test_hosts_and_parameter_names(self):
        hosts = parse_urls(["http://a.example.com:80/x?id=1&user_id=2", "https://a.example.com/?q=",
                            "https://b.example.com/", "http://[bad", "https://a.example.com/?<script>=1"])
        self.assertEqual(hosts, {"a.example.com": {"id", "user_id", "q"}, "b.example.com": set()})


class Wayback(unittest.TestCase):
    def test_queries_follow_the_scope(self):
        scope = Scope.from_lists(["*.example.co.uk", "api.example.com", "*.*.example.org"])
        self.assertEqual(wayback_queries(scope),
                         [("api.example.com", "host"), ("example.co.uk", "domain"), ("example.org", "domain")])

    def test_one_failed_lookup_does_not_lose_the_others(self):
        async def cdx(request):
            if request.query["url"] == "example.org":
                return web.Response(status=503)
            return web.Response(text="http://old.example.com/a?id=1\n")

        async def go():
            app = web.Application()
            app.router.add_get("/cdx", cdx)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]
            try:
                return await fetch_wayback(Scope.from_lists(["*.example.com", "*.example.org"]),
                                           base=f"http://127.0.0.1:{port}/cdx")
            finally:
                await runner.cleanup()

        self.assertEqual(asyncio.run(go()), ({"old.example.com": {"id"}}, ["example.org"]))


class Pipeline(unittest.TestCase):
    def test_imported_hosts_are_gated_before_dns(self):
        resolved = []

        async def resolve(host, sem):
            resolved.append(host)
            return LiveHost(host, ["192.0.2.1"])

        async def nothing(*args, **kwargs):
            return set()

        async def archive(scope):
            return {"old.example.com": {"id"}, "blocked.example.com": {"x"}}, []

        async def no_triage(hosts, concurrency):
            return []

        scope = Scope.from_lists(["*.example.com"], ["blocked.example.com"])
        with mock.patch("crumbtrail.enumerate._resolve", resolve), \
             mock.patch("crumbtrail.enumerate._fetch_crtsh", nothing), \
             mock.patch.object(orchestrator, "fetch_wayback", archive), \
             mock.patch.object(orchestrator, "_triage_all", no_triage):
            result = asyncio.run(orchestrator.run(
                scope, wayback=True, subfinder_hosts={"old.example.com", "new.example.com", "other.test.net"}))

        self.assertEqual(sorted(resolved), ["new.example.com", "old.example.com"])
        self.assertEqual(result.sources, {"new.example.com": ["subfinder"], "old.example.com": ["subfinder", "wayback"]})
        self.assertEqual(result.to_dict()["archived_params"], {"old.example.com": ["id"]})

    def test_archived_names_come_first_and_are_capped(self):
        names = orchestrator._names_for("a", None, {"a": [f"p{i}" for i in range(500)]})
        self.assertEqual(names[:2], ["p0", "p1"])
        self.assertEqual(len(names), 100 + len(COMMON_PARAMS))


if __name__ == "__main__":
    unittest.main()
