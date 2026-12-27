"""Integration & security tests for connect.py localhost server."""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from typing import Dict, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from connect import create_server, run_cli_check
from env_store import load_env
from oauth_providers import HttpResponse


class TestConnectServer(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.env_file = Path(self._td.name) / ".secrets" / "social.env"
        self.mock_responses = []

        def fake_http(method: str, url: str, headers: Dict[str, str], body: Optional[bytes] = None, timeout: int = 15) -> HttpResponse:
            for i, (needle, resp) in enumerate(self.mock_responses):
                if needle in url:
                    self.mock_responses.pop(i)
                    return resp
            raise AssertionError(f"Unexpected remote call: {method} {url}")

        self.fake_http = fake_http
        self.server, self.app = create_server(host="127.0.0.1", port=0, env_path=self.env_file, http_client=fake_http)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self._td.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        body: Optional[dict] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        req_headers = {"Host": f"127.0.0.1:{self.port}"}
        if headers:
            req_headers.update(headers)
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, resp_headers, data

    def test_rejects_non_loopback_bind(self) -> None:
        with self.assertRaises(ValueError):
            create_server(host="0.0.0.0", port=0, env_path=self.env_file)

    def test_security_headers_and_host_and_csrf_guards(self) -> None:
        status, headers, body = self._req("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertIn("Social Hub", body)

        # DNS rebinding Host rejection
        status, _, _ = self._req("GET", "/health", headers={"Host": "evil.example.com"})
        self.assertEqual(status, 403)

        # Missing CSRF token on POST
        status, _, _ = self._req("POST", "/api/ping-all", body={})
        self.assertEqual(status, 403)

        # Bad Origin on POST even with valid CSRF
        status, _, _ = self._req(
            "POST",
            "/api/ping-all",
            body={},
            headers={"X-CSRF-Token": self.app.csrf_token, "Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403)

    def test_end_to_end_oauth_callback_and_secret_masking(self) -> None:
        self.mock_responses = [
            ("oauth2.googleapis.com/token", HttpResponse(200, json.dumps({"access_token": "yt_super_secret_at", "refresh_token": "yt_super_secret_rt"}))),
            ("youtube/v3/channels", HttpResponse(200, json.dumps({"items": [{"snippet": {"title": "My Channel"}}]}))),
        ]
        # 1. Start YouTube OAuth via API
        status, _, data = self._req(
            "POST",
            "/api/oauth/start/youtube",
            body={"fields": {"YOUTUBE_CLIENT_ID": "yt_cid_1", "YOUTUBE_CLIENT_SECRET": "GOCSPX_top_secret_9999"}},
            headers={"X-CSRF-Token": self.app.csrf_token},
        )
        self.assertEqual(status, 200)
        res = json.loads(data)
        self.assertTrue(res["ok"])
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(res["auth_url"]).query)["state"][0]

        # 2. Simulate Google redirecting back to /callback/youtube
        status, headers, _ = self._req("GET", f"/callback/youtube?code=authcode123&state={urllib.parse.quote(state)}")
        self.assertEqual(status, 302)
        self.assertIn("kind=ok", headers["location"])

        # 3. Verify tokens persisted on disk
        saved = load_env(self.env_file)
        self.assertEqual(saved["YOUTUBE_ACCESS_TOKEN"], "yt_super_secret_at")
        self.assertEqual(saved["YOUTUBE_REFRESH_TOKEN"], "yt_super_secret_rt")
        self.assertEqual(saved["YOUTUBE_CHANNEL_TITLE"], "My Channel")

        # 4. Verify secrets NEVER leak in HTML or /api/status
        _, _, html_body = self._req("GET", "/")
        _, _, status_body = self._req("GET", "/api/status")
        for secret in ("GOCSPX_top_secret_9999", "yt_super_secret_at", "yt_super_secret_rt"):
            self.assertNotIn(secret, html_body)
            self.assertNotIn(secret, status_body)

        # 5. Submitting empty password preserves existing secret
        status, _, _ = self._req(
            "POST",
            "/api/save/youtube",
            body={"fields": {"YOUTUBE_CLIENT_ID": "yt_cid_1", "YOUTUBE_CLIENT_SECRET": ""}, "ping": False},
            headers={"X-CSRF-Token": self.app.csrf_token},
        )
        self.assertEqual(status, 200)
        self.assertEqual(load_env(self.env_file)["YOUTUBE_CLIENT_SECRET"], "GOCSPX_top_secret_9999")

        # 6. CLI --check mode works
        self.mock_responses = [
            ("youtube/v3/channels", HttpResponse(200, json.dumps({"items": [{"snippet": {"title": "My Channel"}}]}))),
        ]
        rc = run_cli_check(env_path=self.env_file, http_client=self.fake_http)
        self.assertEqual(rc, 0)

        # 7. Disconnect clears tokens but keeps Client ID/Secret
        status, _, _ = self._req("POST", "/api/disconnect/youtube", body={}, headers={"X-CSRF-Token": self.app.csrf_token})
        self.assertEqual(status, 200)
        after = load_env(self.env_file)
        self.assertNotIn("YOUTUBE_ACCESS_TOKEN", after)
        self.assertNotIn("YOUTUBE_REFRESH_TOKEN", after)
        self.assertEqual(after["YOUTUBE_CLIENT_ID"], "yt_cid_1")


if __name__ == "__main__":
    unittest.main()
