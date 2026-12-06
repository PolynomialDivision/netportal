#!/usr/bin/env python3
"""tests/integration/mock_provider.py (imported by path, unchanged) with what the contract
tests need on top; everything else is the integration test's mock.

    mock_idp.py --port P --client-id netportal --client-secret S

Additions:
- POST /_test/users also remembers every person it was given (`known`, latest definition per
  sub). The snapshot answers the DIRECTORY: by default every known person as last posted, so an
  offboarding round started by one test leaves the other tests' people alone.
- POST /_test/directory {"override": {sub: user | null}} changes (or, null, removes) people
  in the directory only; {"only": [users]} replaces the whole directory; {"reset": true} drops
  overrides, "only", "snapshot" and "fail"; {"snapshot": {field: value}} overrides fields of the
  snapshot's envelope (e.g. "complete": false, an old "generated_at", "schema": 2);
  {"fail": status | null} makes the snapshot answer that HTTP status.
- GET /_test/api-requests: [{"path", "query", "authorized"}] of the snapshot requests since the
  last /_test/directory call.
- A user may carry "omit": ["sub", "preferred_username", "name", "groups"], claims left out of
  the ID token (the portal's fallbacks and refusals).
"""

import argparse
import importlib.util
import json
import urllib.parse
from http.server import ThreadingHTTPServer
from pathlib import Path

_PATH = Path(__file__).resolve().parents[1] / "integration" / "mock_provider.py"
_spec = importlib.util.spec_from_file_location("mock_provider", _PATH)
mock = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mock)


class State(mock.State):
    def __init__(self, port, client_id, client_secret):
        super().__init__(port, client_id, client_secret)
        self.known = {}            # sub -> user (as last posted)
        self.override = {}         # sub -> user or None (removed from the directory)
        self.only = None           # a whole directory instead of known + override
        self.envelope = {}         # snapshot fields to override
        self.fail = None
        self.api_requests = []

    def directory(self):
        if self.only is not None:
            return list(self.only)
        people = dict(self.known)
        for sub, user in self.override.items():
            if user is None:
                people.pop(sub, None)
            else:
                people[sub] = user
        return list(people.values())


def handler(st):
    base = mock.handler(st)

    class H(base):
        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            if url.path == "/v1/snapshot":
                return self.snapshot(url)
            if url.path == "/_test/api-requests":
                return self.send(200, st.api_requests)
            return super().do_GET()

        def snapshot(self, url):
            authorized = self.headers.get("Authorization") == "Bearer " + st.directory_token
            st.api_requests.append({"path": url.path, "query": url.query, "authorized": authorized})
            if not authorized:
                return self.send(401, {"error": "unauthorized"})
            if st.fail:
                return self.send(st.fail, {"error": "failing on purpose"})
            self.send(200, mock.snapshot(st.directory(), **st.envelope))

        def do_POST(self):
            if self.path not in ("/_test/users", "/_test/directory"):
                return super().do_POST()
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            if self.path == "/_test/users":
                st.users = data
                for user in data:
                    st.known[user["sub"]] = user
            else:
                if data.get("reset"):
                    st.override, st.only, st.envelope, st.fail = {}, None, {}, None
                st.override.update(data.get("override") or {})
                if "only" in data:
                    st.only = data["only"]
                st.envelope.update(data.get("snapshot") or {})
                if "fail" in data:
                    st.fail = data["fail"]
                st.api_requests = []
            self.send(200, {"ok": True})

    return H


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--client-id", required=True)
    p.add_argument("--client-secret", required=True)
    a = p.parse_args()
    ThreadingHTTPServer(("127.0.0.1", a.port), handler(State(a.port, a.client_id, a.client_secret))).serve_forever()


if __name__ == "__main__":
    main()
