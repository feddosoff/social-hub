"""Unit tests for oauth_providers.py (all 10 platforms + PKCE + refresh + SSRF checks)."""

from __future__ import annotations

import json
import sys
import unittest
import urllib.parse
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from oauth_providers import (
    HttpResponse,
    OAuthStateStore,
    PLATFORMS,
    ProviderError,
    finish_oauth,
    generate_pkce_pair,
    ping_platform,
    pkce_challenge_from_verifier,
    start_oauth,
    validate_discord_webhook,
    validate_https_origin,
    validate_public_host,
)


class FakeTransport:
    def __init__(self, routes: List[Tuple[str, HttpResponse]]) -> None:
        self.routes = list(routes)
        self.calls: List[Tuple[str, str, Dict[str, str], Optional[str]]] = []

    def __call__(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes] = None,
        timeout: int = 15,
    ) -> HttpResponse:
        body_str = body.decode("utf-8", errors="replace") if body else None
        self.calls.append((method, url, headers, body_str))
        for i, (needle, resp) in enumerate(self.routes):
            if needle in url:
                self.routes.pop(i)
                return resp
        raise AssertionError(f"Unexpected HTTP call: {method} {url}")


class TestOAuthProviders(unittest.TestCase):
    def test_all_10_platforms_registered(self) -> None:
        ids = {p.id for p in PLATFORMS}
        self.assertEqual(
            ids,
            {"youtube", "x", "reddit", "linkedin", "mastodon", "vk", "telegram", "bluesky", "discord", "buffer"},
        )

    def test_pkce_and_state_store(self) -> None:
        verifier, challenge = generate_pkce_pair()
        self.assertGreaterEqual(len(verifier), 43)
        self.assertEqual(challenge, pkce_challenge_from_verifier(verifier))
        self.assertNotIn("=", challenge)

        store = OAuthStateStore(ttl_seconds=60)
        pending = store.create("youtube", "http://127.0.0.1:8787/callback/youtube")
        self.assertIsNone(store.pop("x", pending.state))  # wrong platform consumes or rejects
        pending2 = store.create("youtube", "http://127.0.0.1:8787/callback/youtube")
        popped = store.pop("youtube", pending2.state)
        self.assertIsNotNone(popped)
        self.assertIsNone(store.pop("youtube", pending2.state))  # single-use

    def test_ssrf_and_url_validators(self) -> None:
        self.assertEqual(validate_public_host("https://Mastodon.Social/"), "mastodon.social")
        for bad in ("localhost", "127.0.0.1", "http://mastodon.social", "mastodon.social:8080", "a.local", "evil.com/x"):
            with self.assertRaises(ProviderError):
                validate_public_host(bad)

        self.assertEqual(validate_https_origin("https://bsky.social/"), "https://bsky.social")
        for bad in ("http://bsky.social", "https://127.0.0.1", "https://bsky.social:8443", "https://bsky.social/xrpc"):
            with self.assertRaises(ProviderError):
                validate_https_origin(bad)

        valid_wh = "https://discord.com/api/webhooks/123456789012345678/abcdef1234567890_ABCDEF12345"
        self.assertEqual(validate_discord_webhook(valid_wh), valid_wh)
        for bad in ("http://discord.com/api/webhooks/1/2", "https://evil.com/api/webhooks/123456789012345678/abc"):
            with self.assertRaises(ProviderError):
                validate_discord_webhook(bad)

    def test_youtube_oauth_and_refresh_on_401(self) -> None:
        store = OAuthStateStore()
        env = {"YOUTUBE_CLIENT_ID": "yt_cid", "YOUTUBE_CLIENT_SECRET": "yt_sec"}
        url, _ = start_oauth("youtube", env, store)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertEqual(qs["access_type"][0], "offline")
        self.assertEqual(qs["code_challenge_method"][0], "S256")
        state = qs["state"][0]

        http = FakeTransport(
            [
                ("oauth2.googleapis.com/token", HttpResponse(200, json.dumps({"access_token": "yt_at1", "refresh_token": "yt_rt1"}))),
                ("youtube/v3/channels", HttpResponse(401, json.dumps({"error": {"message": "expired"}}))),
                ("oauth2.googleapis.com/token", HttpResponse(200, json.dumps({"access_token": "yt_at2"}))),
                ("youtube/v3/channels", HttpResponse(200, json.dumps({"items": [{"snippet": {"title": "DuoCinema TV"}}]}))),
            ]
        )
        updates = finish_oauth("youtube", {"code": "c1", "state": state}, env, store, http_client=http)
        self.assertEqual(updates["YOUTUBE_ACCESS_TOKEN"], "yt_at1")
        self.assertEqual(updates["YOUTUBE_REFRESH_TOKEN"], "yt_rt1")
        env.update(updates)

        ping = ping_platform("youtube", env, http_client=http)
        self.assertTrue(ping.ok)
        self.assertEqual(ping.identity, "DuoCinema TV")
        self.assertEqual(ping.env_updates["YOUTUBE_ACCESS_TOKEN"], "yt_at2")

    def test_x_oauth_pkce_public_and_confidential(self) -> None:
        store = OAuthStateStore()
        env = {"X_CLIENT_ID": "x_cid", "X_CLIENT_SECRET": "x_sec"}
        url, _ = start_oauth("x", env, store)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertIn("offline.access", qs["scope"][0])
        self.assertEqual(qs["code_challenge_method"][0], "S256")

        http = FakeTransport(
            [
                ("api.x.com/2/oauth2/token", HttpResponse(200, json.dumps({"access_token": "x_at", "refresh_token": "x_rt"}))),
                ("api.x.com/2/users/me", HttpResponse(200, json.dumps({"data": {"username": "duocinema"}}))),
            ]
        )
        updates = finish_oauth("x", {"code": "xc", "state": qs["state"][0]}, env, store, http_client=http)
        self.assertTrue(http.calls[0][2]["Authorization"].startswith("Basic "))
        env.update(updates)
        ping = ping_platform("x", env, http_client=http)
        self.assertTrue(ping.ok)
        self.assertEqual(ping.identity, "@duocinema")

    def test_reddit_oauth_and_ping(self) -> None:
        store = OAuthStateStore()
        env = {
            "REDDIT_CLIENT_ID": "rcid",
            "REDDIT_CLIENT_SECRET": "rsec",
            "REDDIT_USER_AGENT": "social-hub:v1.0 (by /u/tester)",
        }
        url, _ = start_oauth("reddit", env, store)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertEqual(qs["duration"][0], "permanent")

        http = FakeTransport(
            [
                ("reddit.com/api/v1/access_token", HttpResponse(200, json.dumps({"access_token": "rat", "refresh_token": "rrt"}))),
                ("oauth.reddit.com/api/v1/me", HttpResponse(200, json.dumps({"name": "tester"}))),
            ]
        )
        updates = finish_oauth("reddit", {"code": "rc", "state": qs["state"][0]}, env, store, http_client=http)
        self.assertEqual(http.calls[0][2]["User-Agent"], "social-hub:v1.0 (by /u/tester)")
        env.update(updates)
        ping = ping_platform("reddit", env, http_client=http)
        self.assertTrue(ping.ok)
        self.assertEqual(ping.identity, "u/tester")

    def test_linkedin_oauth_and_person_urn(self) -> None:
        store = OAuthStateStore()
        env = {"LINKEDIN_CLIENT_ID": "lcid", "LINKEDIN_CLIENT_SECRET": "lsec"}
        url, _ = start_oauth("linkedin", env, store)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertIn("w_member_social", qs["scope"][0])

        http = FakeTransport(
            [
                ("linkedin.com/oauth/v2/accessToken", HttpResponse(200, json.dumps({"access_token": "lat"}))),
                ("api.linkedin.com/v2/userinfo", HttpResponse(200, json.dumps({"sub": "abc999", "name": "Demo Dev"}))),
            ]
        )
        updates = finish_oauth("linkedin", {"code": "lc", "state": qs["state"][0]}, env, store, http_client=http)
        env.update(updates)
        ping = ping_platform("linkedin", env, http_client=http)
        self.assertTrue(ping.ok)
        self.assertEqual(ping.env_updates["LINKEDIN_PERSON_URN"], "urn:li:person:abc999")

    def test_mastodon_auto_registration_oauth_and_ping(self) -> None:
        store = OAuthStateStore()
        env = {"MASTODON_INSTANCE": "mastodon.social"}
        http = FakeTransport(
            [
                ("mastodon.social/api/v1/apps", HttpResponse(200, json.dumps({"client_id": "mcid", "client_secret": "msec"}))),
                ("mastodon.social/oauth/token", HttpResponse(200, json.dumps({"access_token": "mat"}))),
                ("mastodon.social/api/v1/accounts/verify_credentials", HttpResponse(200, json.dumps({"acct": "duocinema"}))),
            ]
        )
        url, extra = start_oauth("mastodon", env, store, http_client=http)
        self.assertEqual(extra["MASTODON_CLIENT_ID"], "mcid")
        env.update(extra)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        updates = finish_oauth("mastodon", {"code": "mc", "state": qs["state"][0]}, env, store, http_client=http)
        env.update(updates)
        ping = ping_platform("mastodon", env, http_client=http)
        self.assertTrue(ping.ok)
        self.assertEqual(ping.identity, "@duocinema@mastodon.social")

    def test_vk_id_oauth_21_and_community_token(self) -> None:
        store = OAuthStateStore()
        env = {"VK_CLIENT_ID": "51900000"}
        url, _ = start_oauth("vk", env, store)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertTrue(url.startswith("https://id.vk.ru/authorize?"))
        self.assertEqual(qs["code_challenge_method"][0], "S256")

        http = FakeTransport(
            [
                (
                    "id.vk.ru/oauth2/auth",
                    HttpResponse(200, json.dumps({"access_token": "vkat", "refresh_token": "vkrt", "user_id": 42})),
                ),
                (
                    "id.vk.ru/oauth2/user_info",
                    HttpResponse(200, json.dumps({"user": {"user_id": "42", "first_name": "Ivan", "last_name": "Test"}})),
                ),
                (
                    "api.vk.com/method/groups.getById",
                    HttpResponse(200, json.dumps({"response": {"groups": [{"name": "DuoCinema Club"}]}})),
                ),
            ]
        )
        updates = finish_oauth(
            "vk",
            {"code": "vkc", "state": qs["state"][0], "device_id": "dev-123"},
            env,
            store,
            http_client=http,
        )
        self.assertEqual(updates["VK_DEVICE_ID"], "dev-123")
        env.update(updates)
        env["VK_COMMUNITY_TOKEN"] = "vk1.a.group_token"
        env["VK_GROUP_ID"] = "12345"

        ping = ping_platform("vk", env, http_client=http)
        self.assertTrue(ping.ok)
        self.assertIn("Ivan Test", ping.message)
        self.assertIn("DuoCinema Club", ping.message)

    def test_direct_token_platforms_telegram_bluesky_discord_buffer(self) -> None:
        http = FakeTransport(
            [
                ("api.telegram.org/bot123:abc/getMe", HttpResponse(200, json.dumps({"ok": True, "result": {"username": "duo_bot"}}))),
                ("api.telegram.org/bot123:abc/getChat", HttpResponse(200, json.dumps({"ok": True, "result": {"title": "DuoCinema News"}}))),
                ("bsky.social/xrpc/com.atproto.server.createSession", HttpResponse(200, json.dumps({"did": "did:plc:123", "handle": "duo.bsky.social"}))),
                ("discord.com/api/webhooks/123456789012345678/", HttpResponse(200, json.dumps({"name": "Releases"}))),
                ("mcp.buffer.com/mcp", HttpResponse(200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}))),
            ]
        )
        tg = ping_platform("telegram", {"TELEGRAM_BOT_TOKEN": "123:abc", "TELEGRAM_CHANNEL_ID": "@duonews"}, http_client=http)
        self.assertTrue(tg.ok)
        self.assertIn("DuoCinema News", tg.message)

        bsky = ping_platform("bluesky", {"BLUESKY_HANDLE": "@duo.bsky.social", "BLUESKY_APP_PASSWORD": "xxxx-xxxx-xxxx-xxxx"}, http_client=http)
        self.assertTrue(bsky.ok)
        self.assertEqual(bsky.env_updates["BLUESKY_DID"], "did:plc:123")

        disc = ping_platform(
            "discord",
            {"DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/123456789012345678/abcdef1234567890_ABCDEF12345"},
            http_client=http,
        )
        self.assertTrue(disc.ok)
        self.assertIn("Releases", disc.message)

        buf = ping_platform("buffer", {"BUFFER_API_KEY": "buf_secret_key"}, http_client=http)
        self.assertTrue(buf.ok)


if __name__ == "__main__":
    unittest.main()
