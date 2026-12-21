"""Loopback-only prototype. Run behind a production WSGI server for deployment."""
import argparse
import json
import re
import subprocess
from wsgiref.simple_server import make_server

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
ROUTE = re.compile(rf"/api/resolve/(?:({LABEL})\.)?({LABEL}\.elastos)")


def gateway(binary, backend, pins, owners):
    def application(env, start_response):
        def reply(status, data):
            start_response(status, [("Content-Type", "application/json"),
                                    ("Cache-Control", "no-store")])
            return [json.dumps(data).encode()]

        if env["REQUEST_METHOD"] != "GET":
            return reply("405 Method Not Allowed", {"error": "GET only"})
        match = ROUTE.fullmatch(env["PATH_INFO"].lower())
        if not match or match[2] not in owners:
            return reply("404 Not Found", {"error": "unknown namespace"})
        label, parent = match.groups()
        owner = owners[parent]
        if label:
            args = ["resolve-agent", f"{label}.{parent}", "--owner", owner]
        else:
            args = ["resolve", parent, "--expected-did", owner]
        try:
            result = subprocess.run([binary, *args, *backend, "--pins", pins],
                                    capture_output=True, timeout=25, check=False)
            if result.returncode == 3:
                return reply("404 Not Found", {"error": "name not found"})
            if result.returncode == 2:
                if label and result.stdout:
                    data = json.loads(result.stdout)
                    if data.get("status") == "revoked":
                        return reply("410 Gone", data)
                return reply("409 Conflict", {"error": "verification failed"})
            if result.returncode == 0:
                data = json.loads(result.stdout)
                if not label and data["did"] != owner:
                    return reply("409 Conflict", {"error": "unexpected owner"})
                return reply("200 OK", data)
        except (OSError, subprocess.TimeoutExpired, ValueError, KeyError):
            pass
        return reply("502 Bad Gateway", {"error": "resolver unavailable"})

    return application


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="hns-resolver/target/release/hns-resolver")
    parser.add_argument("--owners", required=True)
    parser.add_argument("--pins", required=True)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument("--static")
    backend.add_argument("--dns")
    args = parser.parse_args()
    with open(args.owners, encoding="utf-8") as source:
        app = gateway(args.binary, ["--static", args.static] if args.static
                      else ["--dns", args.dns], args.pins, json.load(source))
    with make_server("127.0.0.1", 8088, app) as server:
        server.serve_forever()
