# Social Hub — Localhost OAuth 2.0 / 2.1 & Token Hub

[![CI](https://github.com/feddosoff/social-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/feddosoff/social-hub/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](connect.py)

A lightweight, **zero-dependency** Python 3.12 localhost web UI for connecting social platforms via OAuth 2.0 / 2.1 + PKCE, API tokens, and Buffer MCP — keeping all secrets atomically outside any git repository.

---

## Features

- **Zero external dependencies** — pure Python 3.12 standard library (`http.server`, `urllib`, `hashlib`, `secrets`, `unittest`).
- **Strict localhost binding** — listens on `http://127.0.0.1:8787` only.
- **Automatic token rotation** — `--check` refreshes expired `access_token` values via `refresh_token` for YouTube, X, Reddit, and VK ID.
- **Safe atomic `.env` storage** — validates key names, rejects CR/LF/NUL injection, writes atomically via temp file + replace, and stores secrets outside git repositories (`../.secrets/social.env` or `SOCIAL_HUB_ENV_FILE`).
- **Structured logging without leaking secrets** — logs HTTP status/route only, never token values.

## Supported Platforms (10)

| Platform | Auth Flow | Redirect URI |
|---|---|---|
| **YouTube** | Google OAuth 2.0 + PKCE (`refresh_token`) | `http://127.0.0.1:8787/callback/youtube` |
| **X (Twitter)** | OAuth 2.0 + PKCE (`offline.access`) | `http://127.0.0.1:8787/callback/x` |
| **Reddit** | OAuth 2.0 (`duration=permanent`) | `http://127.0.0.1:8787/callback/reddit` |
| **LinkedIn** | OAuth 2.0 + OIDC (`w_member_social`) | `http://127.0.0.1:8787/callback/linkedin` |
| **Mastodon** | OAuth 2.0 + PKCE (auto app registration) | `http://127.0.0.1:8787/callback/mastodon` |
| **VK** | VK ID OAuth 2.1 + PKCE (`device_id`) and/or group token | `http://127.0.0.1:8787/callback/vk` |
| **Telegram** | Bot Token (`@BotFather`) + channel ID | — |
| **Bluesky** | Handle + App Password (AT Protocol) | — |
| **Discord** | Webhook URL and/or Bot Token | — |
| **Buffer Free** *(TikTok, IG Reels, Threads)* | API Key + official Buffer MCP (`https://mcp.buffer.com/mcp`) | — |

## Quick Start

```bash
# Start local web UI on http://127.0.0.1:8787
python connect.py

# Check & auto-refresh connected tokens from CLI
python connect.py --check

# Override secrets file location
SOCIAL_HUB_ENV_FILE=/path/to/social.env python connect.py --check
```

See [`social.env.example`](social.env.example) for all environment variable names.

## Tests

```bash
python -m unittest discover -s tests -v
```

*(17 unit tests covering OAuth/PKCE state & callback handling, safe `.env` serialization/atomic writes, and the localhost HTTP server.)*

---

## Кратко (RU)

Локальный веб-интерфейс (чистый Python 3.12, **0 внешних зависимостей**) для подключения 10 соцсетей через OAuth 2.0 / 2.1 + PKCE, токены и Buffer MCP. Хранит секреты атомарно вне git-репозиториев (`../.secrets/social.env` или `SOCIAL_HUB_ENV_FILE`), автоматически обновляет `access_token` через `refresh_token`. Запуск тестов: `python -m unittest discover -s tests -v`.

## License

[MIT](LICENSE)
