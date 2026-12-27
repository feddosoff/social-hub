"""Unit tests for env_store.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from env_store import load_env, mask_secret, update_env


class TestEnvStore(unittest.TestCase):
    def test_roundtrip_preserves_comments_and_quotes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / ".secrets" / "social.env"
            env_file.parent.mkdir(parents=True)
            env_file.write_text(
                "# Header comment\n"
                "EXISTING_KEY=keep_me\n"
                "SPECIAL_OLD=\"hello # world\"\n",
                encoding="utf-8",
            )
            update_env(
                {
                    "NEW_SIMPLE": "abc123",
                    "WITH_SPACES": 'social-hub:v1.0 (by /u/test "user")',
                    "SPECIAL_OLD": "updated # value",
                },
                env_file,
            )
            raw = env_file.read_text(encoding="utf-8")
            self.assertIn("# Header comment", raw)
            parsed = load_env(env_file)
            self.assertEqual(parsed["EXISTING_KEY"], "keep_me")
            self.assertEqual(parsed["NEW_SIMPLE"], "abc123")
            self.assertEqual(parsed["WITH_SPACES"], 'social-hub:v1.0 (by /u/test "user")')
            self.assertEqual(parsed["SPECIAL_OLD"], "updated # value")

    def test_delete_key_with_none(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / "social.env"
            update_env({"A_TOKEN": "123", "B_TOKEN": "456"}, env_file)
            update_env({"A_TOKEN": None}, env_file)
            parsed = load_env(env_file)
            self.assertNotIn("A_TOKEN", parsed)
            self.assertEqual(parsed["B_TOKEN"], "456")

    def test_rejects_injection_and_bad_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / "social.env"
            with self.assertRaises(ValueError):
                update_env({"GOOD_KEY": "line1\nEVIL=1"}, env_file)
            with self.assertRaises(ValueError):
                update_env({"GOOD_KEY": "line1\rEVIL=1"}, env_file)
            with self.assertRaises(ValueError):
                update_env({"bad_lower": "val"}, env_file)
            with self.assertRaises(ValueError):
                update_env({"KEY WITH SPACE": "val"}, env_file)

    def test_mask_secret(self) -> None:
        self.assertEqual(mask_secret(""), "")
        self.assertEqual(mask_secret("short"), "••••")
        self.assertEqual(mask_secret("GOCSPX-secret-token-9876"), "GO••••9876")
        self.assertNotIn("secret", mask_secret("GOCSPX-secret-token-9876"))


if __name__ == "__main__":
    unittest.main()
