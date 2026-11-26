import json
import unittest

from dns_sim.cache import CachePolicy
from dns_sim.inference import infer_from_records, sample_failure_records
from dns_sim.model import ChangeOp, Scenario
from dns_sim.net import ResolveContext, WireBus, self_test_roundtrip
from dns_sim.nodes import CacheNode
from dns_sim.playbooks import build_and_verify_safe_plan, simulate_remediation
from dns_sim.predictor import compare_predictions, predict_scenario
from dns_sim.scenarios import SCENARIOS, SCENARIO_BY_ID
from dns_sim.seed import build_environment, environment_stats
from dns_sim.simulator import run_scenario
from dns_sim.udplink import loopback_self_check
from dns_sim.wire import Message, RR, TYPE_A, TYPE_SOA


class WireTests(unittest.TestCase):
    def test_query_and_response_roundtrip(self):
        q = Message.query("WWW.Example.CN", "A")
        q2 = Message.unpack(q.pack())
        self.assertEqual(q2.first_question().name, "www.example.cn.")
        self.assertEqual(q2.first_question().qtype, TYPE_A)
        self.assertTrue(self_test_roundtrip())

    def test_soa_negative_ttl_fields_survive_wire(self):
        rr = RR.soa("example.cn.", minimum=123, ttl=456)
        msg = Message(qr=1, rcode=3, authority=[rr])
        decoded = Message.unpack(msg.pack())
        soa = decoded.authority[0]
        self.assertEqual(soa.rtype, TYPE_SOA)
        self.assertEqual(soa.ttl, 456)
        self.assertEqual(soa.parsed["minimum"], 123)

    def test_real_udp_loopback(self):
        result = loopback_self_check()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["nxdomain_response"]["rcode_name"], "NXDOMAIN")


class EnvironmentTests(unittest.TestCase):
    def test_scale_requirement(self):
        stats = environment_stats(build_environment())
        self.assertGreaterEqual(stats["zone_count"], 40)
        self.assertGreaterEqual(stats["distinct_name_count"], 100)
        self.assertGreaterEqual(len(SCENARIOS), 40)


class SubtreeCacheTests(unittest.TestCase):
    class FakeUpstream:
        id = "fake-upstream"

        def __init__(self):
            self.queries = 0

        def handle_wire(self, message, ctx):
            self.queries += 1
            q = message.first_question()
            resp = Message(qr=1, rcode=0, msg_id=message.msg_id)
            resp.questions = list(message.questions)
            resp.answers.append(RR.a(q.name, "203.0.113.1", 60))
            return resp

    def _context(self, t=100):
        return ResolveContext(now=t, bus=WireBus())

    def test_negative_subtree_covers_new_child(self):
        upstream = self.FakeUpstream()
        policy = CachePolicy("sub", "sub", "recursor", negative_min_ttl=100, negative_max_ttl=100, negative_subtree=True)
        node = CacheNode("n", policy, upstream=upstream)
        ctx = self._context()
        neg = Message(qr=1, rcode=3)
        neg.authority.append(RR.soa("apexdemo.cn.", minimum=300, ttl=3600))
        node.store_response("blockme.apexdemo.cn.", TYPE_A, neg, 100, ctx)

        result = node.resolve("child.blockme.apexdemo.cn.", TYPE_A, ctx)
        self.assertEqual(result.rcode, 3)
        self.assertEqual(upstream.queries, 0)

    def test_exact_negative_does_not_cover_child(self):
        upstream = self.FakeUpstream()
        policy = CachePolicy("exact", "exact", "recursor", negative_min_ttl=100, negative_max_ttl=100, negative_subtree=False)
        node = CacheNode("n", policy, upstream=upstream)
        ctx = self._context()
        neg = Message(qr=1, rcode=3)
        neg.authority.append(RR.soa("apexdemo.cn.", minimum=300, ttl=3600))
        node.store_response("blockme.apexdemo.cn.", TYPE_A, neg, 100, ctx)

        result = node.resolve("child.blockme.apexdemo.cn.", TYPE_A, ctx)
        self.assertEqual(result.rcode, 0)
        self.assertEqual(upstream.queries, 1)


class ScenarioPredictionTests(unittest.TestCase):
    def test_every_scenario_matches_query_by_query(self):
        failures = []
        compared = 0
        for scenario in SCENARIOS:
            actual = run_scenario(scenario)
            predicted = predict_scenario(scenario)
            result = compare_predictions(actual, predicted)
            compared += result["compared_queries"]
            if not result["perfect"]:
                failures.append((scenario.id, result))
        self.assertFalse(failures, json.dumps(failures[:2], ensure_ascii=False, default=str))
        self.assertGreater(compared, 100000)

    def test_classic_incident_has_long_tail_path(self):
        scenario = SCENARIO_BY_ID["chg-005-delete-add-45s"]
        report = run_scenario(scenario)
        affected = [p["dns"] for p in report["paths"].values() if p["dns"]["affected"]]
        self.assertTrue(affected)
        self.assertGreaterEqual(max(d["recovery"] - d["first_failure"] for d in affected), 1800)

    def test_inference_ranks_cache_level(self):
        scenario = SCENARIO_BY_ID["chg-005-delete-add-45s"]
        records = sample_failure_records(scenario, per_path=2)
        result = infer_from_records(scenario, records)
        self.assertGreater(len(result["suspects"]), 0)
        self.assertIn("recursor", {x["layer"] for x in result["suspects"]})


class PlaybookTests(unittest.TestCase):
    def test_safe_plan_has_zero_nxdomain(self):
        result = build_and_verify_safe_plan()
        self.assertTrue(result["verification"]["zero_nxdomain"], result["verification"])
        self.assertTrue(result["verification"]["prediction_perfect"])
        self.assertGreater(result["lead"]["advance_seconds"], 300)

    def test_full_ordered_purge_recovers_long_tail(self):
        scenario = SCENARIO_BY_ID["chg-009-delete-add-180s"]
        result = simulate_remediation(scenario, purge_at=1000)
        wait = result["variants"]["wait_only"]
        full = result["variants"]["all"]
        self.assertLess(full["worst_recovery"], wait["worst_recovery"])
        self.assertLessEqual(full["worst_seconds_after_purge"], 600)


if __name__ == "__main__":
    unittest.main(verbosity=2)
