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

    def request(self, seq, key="agent.key"):
        return self.cli("agent-request", "--key", key, "--name", NAME, "--seq", seq,
                        "--owner", self.owner, "--exp", self.expiry)

    def grant(self, seq, key="agent.key"):
        return self.cli("delegate", "--key", "owner.key", "--name", NAME,
                        "--request", self.request(seq, key))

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


if __name__ == "__main__":
    unittest.main()
