"""Tests for the Subfinder and Wayback sources. Nothing here leaves the machine."""

import asyncio
import subprocess
import unittest
from unittest import mock

from aiohttp import web

from crumbtrail import cli, orchestrator
from crumbtrail.active import COMMON_PARAMS
from crumbtrail.enumerate import LiveHost, enumerate_scope
from crumbtrail.scope import Scope
from crumbtrail.sources import fetch_wayback, run_subfinder, parse_subfinder, parse_urls, wayback_queries


class Subfinder(unittest.TestCase):
    def test_plain_and_json_lines(self):
        lines = ["a.example.com\n", "", "B.Example.com.", "*.c.example.com",
                 '{"host":"d.example.com","source":"crtsh"}', "{broken", "not a host", "[INF] done"]
        self.assertEqual(parse_subfinder(lines),
                         {"a.example.com", "b.example.com", "c.example.com", "d.example.com"})


    def test_runs_only_on_wildcards_and_survives_a_failure(self):
        ran = []

        def fake(cmd, **kwargs):
            ran.append(cmd[-1])
            if cmd[-1] == "example.org":
                raise subprocess.TimeoutExpired(cmd, 1)
            return subprocess.CompletedProcess(cmd, 0, "a.example.com\nb.example.com\n", "")

        scope = Scope.from_lists(["*.example.com", "*.example.org", "api.example.net"])
        with mock.patch("crumbtrail.sources.subprocess.run", fake):
            self.assertEqual(run_subfinder(scope, "subfinder"), {"a.example.com", "b.example.com"})
        self.assertEqual(ran, ["example.com", "example.org"])

    def test_flag_works_without_a_file(self):
        seen = {}

        async def fake_run(scope, **kwargs):
            seen.update(kwargs)
            return orchestrator.RunResult([], [])

        with mock.patch.object(cli, "find_subfinder", lambda: "/bin/subfinder"), \
             mock.patch.object(cli, "run_subfinder", lambda scope, binary: {"a.example.com"}), \
             mock.patch.object(cli, "run", fake_run):
            cli.main(["--in", "*.example.com", "--subfinder", "--no-colour"])
        self.assertEqual(seen["subfinder_hosts"], {"a.example.com"})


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

    def ask(self, scope, handler):
        """Run fetch_wayback against a local stand-in for the archive."""
        async def go():
            app = web.Application()
            app.router.add_get("/cdx", handler)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]
            try:
                return await fetch_wayback(Scope.from_lists(scope), base=f"http://127.0.0.1:{port}/cdx")
            finally:
                await runner.cleanup()

        with mock.patch("crumbtrail.sources._RETRY_WAIT", 0):
            return asyncio.run(go())

    def test_one_failed_lookup_does_not_lose_the_others(self):
        async def cdx(request):
            if request.query["url"] == "example.org":
                return web.Response(status=503)
            return web.Response(text="http://old.example.com/a?id=1\n")

        self.assertEqual(self.ask(["*.example.com", "*.example.org"], cdx),
                         ({"old.example.com": {"id"}}, {"example.org": "HTTP 503"}))

    def test_busy_archive_is_retried_with_lighter_requests(self):
        asked = []

        async def cdx(request):
            asked.append(("collapse" in request.query, int(request.query["limit"])))
            if len(asked) < 3:
                return web.Response(status=504)
            return web.Response(text="https://example.com/\n")

        self.assertEqual(self.ask(["example.com"], cdx), ({"example.com": set()}, {}))
        self.assertEqual(asked, [(True, 10_000), (False, 10_000), (False, 1_000)])

    def test_a_refusal_is_not_retried(self):
        calls = []

        async def cdx(request):
            calls.append(1)
            return web.Response(status=403)

        self.assertEqual(self.ask(["example.com"], cdx), ({}, {"example.com": "HTTP 403"}))
        self.assertEqual(len(calls), 1)


class Pipeline(unittest.TestCase):
    def test_hosts_named_in_the_scope_are_always_checked(self):
        async def resolve(host, sem):
            return LiveHost(host, ["192.0.2.1"])

        async def nothing(*args, **kwargs):
            return set()

        scope = Scope.from_lists(["api.example.com", "no.example.com", "*.example.org"], ["no.example.com"])
        with mock.patch("crumbtrail.enumerate._resolve", resolve), \
             mock.patch("crumbtrail.enumerate._fetch_crtsh", nothing):
            live = asyncio.run(enumerate_scope(scope))
        self.assertEqual([h.host for h in live], ["api.example.com"])

    def test_imported_hosts_are_gated_before_dns(self):
        resolved = []

        async def resolve(host, sem):
            resolved.append(host)
            return LiveHost(host, ["192.0.2.1"])

        async def nothing(*args, **kwargs):
            return set()

        async def archive(scope):
            return {"old.example.com": {"id"}, "blocked.example.com": {"x"}}, {}

        async def no_triage(hosts, _scope, concurrency):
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
