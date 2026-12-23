"""End-to-end tests with fresh local keys, offline DNS and the WSGI app."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from gateway import gateway

BIN = ROOT / "hns-resolver/target/debug/hns-resolver"
NAME = "alice.demo.elastos"


class Delegation(unittest.TestCase):
    def cli(self, *args, code=0):
        result = subprocess.run([BIN, *args], cwd=self.tmp.name, text=True,
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, code, result.stderr)
        return result.stdout.strip()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.zone = Path(self.tmp.name) / "zone.json"
        self.owner = self.cli("keygen", "--out", "owner.key")
        self.agent = self.cli("keygen", "--out", "agent.key")
        self.parent = self.cli("sign", "--name", "demo.elastos", "--seq", "1",
                               "--key", "owner.key")
        self.expiry = str(int(time.time()) + 3600)
        self.app = gateway(BIN, ["--static", self.zone], self.zone.with_suffix(".pins"),
                           {"demo.elastos": self.owner})

    def request(self, seq, key="agent.key", exp=None):
        return self.cli("agent-request", "--key", key, "--name", NAME, "--seq", seq,
                        "--owner", self.owner, "--exp", exp or self.expiry)

    def grant(self, seq, key="agent.key", exp=None):
        return self.cli("delegate", "--key", "owner.key", "--name", NAME,
                        "--request", self.request(seq, key, exp))

    def sign_parent(self, seq, key="owner.key", *extra):
        return self.cli("sign", "--name", "demo.elastos", "--seq", seq, "--key", key, *extra)

    def publish(self, *records):
        self.zone.write_text(json.dumps({"_elastos.demo.elastos": [self.parent],
                                         "_agent." + NAME: records}))

    def get(self, status, name=NAME):
        responses = []
        body = self.app({"REQUEST_METHOD": "GET", "PATH_INFO": "/api/resolve/" + name},
                        lambda s, h: responses.append(s))
        self.assertEqual(int(responses[0][:3]), status, body)
        return json.loads(b"".join(body))

    def test_lifecycle(self):
        record = self.grant("1")
        self.publish(record)
        self.assertEqual(self.get(200, "demo.elastos")["did"], self.owner)
        self.assertEqual(self.get(200)["did"], self.agent)
        self.assertEqual(self.get(200, NAME.upper())["status"], "active")
        revoke = self.cli("revoke", "--key", "owner.key", "--name", NAME, "--seq", "2")
        self.publish(revoke)
        self.assertIsNone(self.get(410)["did"])
        self.publish(record)
        self.get(409)
        self.publish(self.grant("2"))
        self.get(409)
        new = self.cli("keygen", "--out", "new.key")
        self.publish(self.grant("3", "new.key"))
        self.assertEqual(self.get(200)["did"], new)

    def test_fail_closed(self):
        self.get(404, "alice.other.elastos")
        self.get(404, "bob." + NAME)
        request = self.request("1")
        for name, key, value in [(NAME, "agent.key", request),
                                 ("bob.demo.elastos", "owner.key", request),
                                 (NAME, "owner.key", "2" + request[1:])]:
            self.cli("delegate", "--name", name, "--key", key, "--request", value, code=2)
        self.cli("agent-request", "--key", "agent.key", "--owner", self.owner,
                 "--seq", "1", "--name", NAME, "--exp", "1", code=2)
        record = self.grant("1")
        self.publish(record, record)
        self.get(409)
        self.publish(record.replace(" 1 ", " 2 "))
        self.get(409)
        self.parent = "elastos-id1 did=" + self.owner
        self.publish(record)
        self.get(409)
        self.parent = self.cli("sign", "--name", "demo.elastos", "--seq", "1",
                               "--key", "agent.key")
        self.publish(record)
        self.get(409)
        self.get(409, "demo.elastos")

    def test_expired_grant_still_blocks_older_sequence(self):
        old = self.grant("1")
        expiry = int(time.time()) + 2
        self.publish(self.grant("2", exp=str(expiry)))
        while time.time() <= expiry + 0.1:
            time.sleep(0.1)
        self.get(409)
        self.publish(old)
        self.get(409)
        self.publish(self.grant("3"))
        self.assertEqual(self.get(200)["seq"], 3)

    def test_parent_sequence_survives_agent_failure(self):
        old, new = self.parent, self.sign_parent("2")
        grant = self.grant("1")
        for records, status in [((), 404), ((grant, grant), 409), (("elastos-agent1 bad",), 409)]:
            with self.subTest(records=records):
                self.zone.with_suffix(".pins").unlink(missing_ok=True)
                self.parent = new
                self.publish(*records)
                self.get(status)
                self.parent = old
                self.publish(grant)
                self.get(409)
                self.parent = new
                self.publish(grant)
                self.get(200)

    def test_expired_parent_still_blocks_older_sequence(self):
        old, grant = self.parent, self.grant("1")
        self.publish(grant)
        self.get(200)
        expiry = int(time.time()) + 2
        self.parent = self.sign_parent("2", "owner.key", "--exp", str(expiry))
        while time.time() <= expiry + 0.1:
            time.sleep(0.1)
        self.publish(grant)
        self.get(409)
        self.parent = old
        self.publish(grant)
        self.get(409)
        self.parent = self.sign_parent("3")
        self.publish(grant)
        self.get(200)

    def test_rejected_parent_is_never_pinned(self):
        owner_parent, grant = self.parent, self.grant("1")
        self.parent = self.sign_parent("9", "agent.key")
        self.publish(grant)
        self.get(409)
        self.assertFalse(self.zone.with_suffix(".pins").exists())
        self.parent = owner_parent
        self.publish(grant)
        self.get(200)


if __name__ == "__main__":
    unittest.main()
