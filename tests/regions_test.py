import asyncio, sys, unittest, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/regions"))
from policy import *
from resolver import *
import dns.rrset


class Policy(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(profiles={}, rules={})
        for code in ["HK", "TW"]:
            update(
                self.cfg,
                dict(
                    action="profile",
                    name=code,
                    region=code,
                    mode="socks",
                    host="server.test",
                    port=1080,
                ),
            )
        self.rules = self.cfg["rules"]
        self.rules.update(
            {
                "jobs.example": "r1",
                "watch.video.example": "r2",
                "video.example": "default",
            }
        )

    def test_suffix_and_transfer(self):
        self.assertEqual(match(self.rules, "www.watch.video.example"), "r2")
        self.assertEqual(match(self.rules, "www.video.example"), "default")
        self.assertIsNone(match(self.rules, "fakejobs.example"))
        r = dict(action="rules", id="r2", domains=["jobs.example"])
        c = update(self.cfg, r)["confirm"]
        self.assertEqual(c, {"jobs.example": "r1"})
        self.assertEqual(self.rules["jobs.example"], "r1")
        update(self.cfg, dict(r, transfer=c))
        self.assertEqual(self.rules["jobs.example"], "r2")

    def test_group_lifecycle(self):
        hosts = ["watch.video.example", "media.test"]
        create = dict(action="group", group="影片網站", domains=hosts, id="r2")
        update(self.cfg, create)
        self.assertEqual(self.cfg["groups"]["影片網站"], sorted(hosts))
        for req in (create, dict(create, group="other"), dict(create, action="rules"),
                    dict(action="remove", domain=hosts[0])):
            with self.assertRaises(ValueError):
                update(self.cfg, req)
        edit = dict(create, original="影片網站", group="新名稱", id="r1", domains=hosts[:1])
        confirm = update(self.cfg, edit)["confirm"]
        self.assertEqual(confirm, {hosts[0]: "r2"})
        self.assertEqual(self.rules[hosts[1]], "r2")
        update(self.cfg, dict(edit, transfer=confirm))
        self.assertNotIn(hosts[1], self.rules)
        self.assertEqual(match(self.rules, "www." + hosts[0]), "r1")
        update(self.cfg, dict(action="remove_group", group="新名稱"))
        self.assertFalse(self.cfg["groups"])
        self.assertEqual(match(self.rules, hosts[0]), "default")
        self.assertEqual(self.rules["jobs.example"], "r1")

    def test_collision(self):
        ip = "8.8.8.8"
        answers = {"jobs.example": {ip: 50}, "watch.video.example": {ip: 100}}
        self.assertEqual(assignments(self.cfg, answers, 40)[ip], ["r1", "r2"])
        self.assertEqual(assignments(self.cfg, answers, 50)[ip], ["r2"])

    def test_learning(self):
        l = Learning({})
        l.observe(self.rules, "a", "watch.video.example", 100)
        l.observe(self.rules, "b", "noise.test", 101)
        l.observe(self.rules, "a", "media.test", 101)
        l.observe(self.rules, "a", "noise.test", 121)
        self.assertEqual(list(l.rows), ["media.test"])
        self.assertEqual(l.rows["media.test"]["r2"]["source"], "watch.video.example")
        self.assertNotIn("media.test", self.rules)
        l.prune(self.cfg["profiles"], self.rules, 101 + 14 * 86400)
        self.assertFalse(l.rows)

    def test_manual_window_and_delayed_batches(self):
        learner = Learning({})
        learner.start("a", "r1", 120)
        learner.stop(145)
        for stamp in (119, 120, 144, 145, 150):
            learner.observe(self.rules, "a", str(stamp) + ".test", stamp)
        self.assertEqual(set(learner.rows), {"120.test", "144.test"})

    def test_vip_port_is_not_an_address(self):
        from unittest.mock import patch
        import network

        data = "dc-r2: #480, ESTABLISHED, IKEv2\n  local  * @ 192.0.2.40[4500] [10.2.3.4]\n  dc-r2: #1, INSTALLED"
        with patch.object(network, "call", return_value=data):
            self.assertEqual(network.vip("r2"), "10.2.3.4")

    def test_aaaa(self):
        q = dns.message.make_query("jobs.example", "AAAA")
        e = type("Engine", (), {"cfg": self.cfg})
        self.assertFalse(
            dns.message.from_wire(asyncio.run(answer(q.to_wire(), e))).answer
        )

    def test_poison(self):
        r = dns.message.make_response(
            dns.message.make_query("jobs.example", "A")
        )
        r.answer.append(dns.rrset.from_text("unrelated.org.", 45, "IN", "A", "8.8.8.8"))
        self.assertFalse(public_answers(r))
        r.answer.append(
            dns.rrset.from_text("jobs.example.", 45, "IN", "A", "127.0.0.1")
        )
        with self.assertRaises(ValueError):
            public_answers(r)


if __name__ == "__main__":
    unittest.main()
