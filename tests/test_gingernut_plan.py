"""Tests for the gingernut-plan bridge.

Builds real ScoredHost/RunResult objects (no network) and checks that
crumbtrail emits a gingernut-ready plan: credentialed and id-param hosts
become candidates, tidy hosts don't, and the files are in gingernut's input
shape. gingernut sits beside crumbtrail in the test layout, so the sibling
import and its object-id annotation are exercised too.

Standard library only: python -m unittest.
"""
import json
import tempfile
import unittest
from pathlib import Path

from crumbtrail.orchestrator import RunResult
from crumbtrail.scoring import Finding, ScoredHost
from crumbtrail import gingernut_plan


def host(name, findings=(), params=()):
    s = ScoredHost(host=name, score=0, findings=list(findings), params=list(params))
    s.score = sum(f.weight for f in s.findings)
    return s


CORS = Finding("cors_creds_reflect", 40, "reflects Origin with credentials:true", "cors")
DESER = Finding("deser_sink", 35, "serialised objects present at set-cookie", "deserialisation")
HDR = Finding("hdr_no_hsts", 6, "missing strict-transport-security", "headers")


def result_with(*hosts):
    return RunResult(scope_apexes=["target.com"],
                     live_hosts=[h.host for h in hosts], ranked=list(hosts))


class PlanBuilding(unittest.TestCase):
    def test_credentialed_host_becomes_a_candidate(self):
        plan = gingernut_plan.build_plan(result_with(host("api.target.com", [CORS])))
        urls = [r["url"] for r in plan["requests"]]
        self.assertIn("https://api.target.com/", urls)
        self.assertIn("api.target.com", plan["scope"])

    def test_object_param_becomes_an_idor_candidate(self):
        h = host("app.target.com", [HDR], params=["id", "page", "user"])
        plan = gingernut_plan.build_plan(result_with(h))
        urls = " ".join(r["url"] for r in plan["requests"])
        self.assertIn("?id=", urls)
        self.assertIn("?user=", urls)
        self.assertNotIn("?page=", urls, "non-object params shouldn't be candidates")

    def test_tidy_host_is_skipped(self):
        # only a header nit, no credentialed surface, no id params -> nothing
        plan = gingernut_plan.build_plan(result_with(host("www.target.com", [HDR])))
        self.assertEqual(plan["requests"], [])

    def test_requests_are_in_gingernut_shape(self):
        plan = gingernut_plan.build_plan(result_with(host("api.target.com", [DESER])))
        for r in plan["requests"]:
            self.assertEqual(set(r) >= {"method", "url", "headers", "body"}, True)
            self.assertEqual(r["method"], "GET")

    def test_profiles_template_has_owner_and_attacker(self):
        plan = gingernut_plan.build_plan(result_with(host("api.target.com", [CORS])))
        self.assertEqual(set(plan["profiles"]), {"owner", "attacker", "anonymous"})
        self.assertTrue(plan["profiles"]["anonymous"]["anonymous"])


class PlanWriting(unittest.TestCase):
    def test_write_plan_emits_three_files_gingernut_can_read(self):
        h = host("api.target.com", [CORS], params=["id"])
        with tempfile.TemporaryDirectory() as d:
            summary = gingernut_plan.write_plan(result_with(h), d)
            out = Path(d)
            self.assertTrue((out / "requests.json").exists())
            self.assertTrue((out / "profiles.json").exists())
            self.assertTrue((out / "NEXT_STEPS.txt").exists())
            reqs = json.loads((out / "requests.json").read_text())
            profiles = json.loads((out / "profiles.json").read_text())
        self.assertGreaterEqual(summary["requests"], 2)  # root + ?id=
        # The files must load through gingernut's own parsers unchanged.
        if gingernut_plan.gingernut_available():
            from gingernut.capture import load_requests_json, load_profiles
            with tempfile.TemporaryDirectory() as d2:
                rp = Path(d2) / "r.json"
                pp = Path(d2) / "p.json"
                rp.write_text(json.dumps(reqs))
                pp.write_text(json.dumps(profiles))
                loaded_reqs = load_requests_json(rp)
                loaded_ids = load_profiles(pp)
            self.assertEqual(loaded_reqs[0].method, "GET")
            self.assertEqual(loaded_ids[0].name, "owner")

    def test_object_ref_annotation_present_on_id_candidate(self):
        h = host("api.target.com", params=["id"])
        plan = gingernut_plan.build_plan(result_with(h))
        id_req = [r for r in plan["requests"] if "?id=" in r["url"]][0]
        self.assertIn("object", id_req["_hint"].lower())


if __name__ == "__main__":
    unittest.main()
