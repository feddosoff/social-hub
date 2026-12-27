"""OAuth 2.0 / 2.1 + Token providers for Social Hub (stdlib only).

Supports 10 platforms:
  OAuth 2.0/2.1: youtube, x, reddit, linkedin, mastodon (auto-app-reg), vk (VK ID 2.1 + community token)
  Direct auth:   telegram (Bot API), bluesky (AT Protocol App Password), discord (Webhook/Bot)
  Layer 1 MCP:   buffer (TikTok, Instagram Reels, Threads via Buffer Free + Buffer MCP)
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from env_store import mask_secret

DEFAULT_BASE_URL = "http://127.0.0.1:8787"
DEFAULT_TIMEOUT = 15

PUBLIC_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
DISCORD_WEBHOOK_RE = re.compile(
    r"^https://(?:(?:ptb|canary)\.)?(?:discord|discordapp)\.com/api/webhooks/\d{15,25}/[A-Za-z0-9_-]{20,120}$"
)


class ProviderError(RuntimeError):
    """Safe user-facing error from an OAuth/API provider."""


@dataclass
class HttpResponse:
    status: int
    body: str
    headers: Dict[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        if not self.body.strip():
            return {}
        try:
            return json.loads(self.body)
        except json.JSONDecodeError as exc:
            raise ProviderError(f"Ответ сервера не является JSON (HTTP {self.status})") from exc


HttpClient = Callable[[str, str, Dict[str, str], Optional[bytes], int], HttpResponse]


def default_http_client(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> HttpResponse:
    req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResponse(status=resp.status, body=raw, headers=resp_headers)
    except urllib.error.HTTPError as err:
        raw = ""
        try:
            raw = err.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        resp_headers = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
        return HttpResponse(status=err.code, body=raw, headers=resp_headers)
    except urllib.error.URLError as err:
        raise ProviderError(f"Сетевая ошибка: {err.reason}") from err
    except TimeoutError as err:
        raise ProviderError("Тайм-аут запроса к API площадки") from err


def generate_pkce_pair() -> Tuple[str, str]:
    """Generate RFC 7636 PKCE (code_verifier, S256 code_challenge)."""
    verifier = secrets.token_urlsafe(64)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _basic_auth(client_id: str, client_secret: str) -> str:
    raw = f"{client_id}:{client_secret}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _extract_error(resp: HttpResponse) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            for key in ("error_description", "message", "detail", "description"):
                val = data.get(key)
                if isinstance(val, str) and val.strip():
                    return f"HTTP {resp.status}: {val.strip()[:220]}"
            err = data.get("error")
            if isinstance(err, str) and err.strip():
                return f"HTTP {resp.status}: {err.strip()[:220]}"
            if isinstance(err, dict):
                msg = err.get("message") or err.get("error_msg")
                if isinstance(msg, str) and msg.strip():
                    return f"HTTP {resp.status}: {msg.strip()[:220]}"
    except ProviderError:
        pass
    snippet = resp.body.strip().replace("\r", " ").replace("\n", " ")[:180]
    return f"HTTP {resp.status}: {snippet}" if snippet else f"HTTP {resp.status}"


def validate_public_host(raw: str, label: str = "Домен") -> str:
    """Normalize and validate a public hostname (blocks SSRF / localhost / IP literals)."""
    val = (raw or "").strip().lower()
    if val.startswith("https://"):
        val = val[len("https://") :]
    elif val.startswith("http://"):
        raise ProviderError(f"{label}: разрешён только HTTPS")
    val = val.rstrip("/")
    if "/" in val or ":" in val or "@" in val or "?" in val or "#" in val:
        raise ProviderError(f"{label}: укажите только домен без пути и порта (например, mastodon.social)")
    if not PUBLIC_HOST_RE.match(val):
        raise ProviderError(f"{label}: некорректный публичный домен ({val!r})")
    if val in ("localhost", "localhost.localdomain") or val.endswith(".local") or val.endswith(".internal"):
        raise ProviderError(f"{label}: локальные адреса запрещены")
    return val


def validate_https_origin(raw: str, label: str = "URL") -> str:
    """Validate an https://<public-host> origin with no path/query."""
    val = (raw or "").strip()
    parsed = urllib.parse.urlsplit(val)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ProviderError(f"{label}: нужен чистый HTTPS-адрес без логина/пароля")
    if parsed.port is not None:
        raise ProviderError(f"{label}: нестандартные порты запрещены")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ProviderError(f"{label}: укажите только базовый домен (например, https://bsky.social)")
    host = validate_public_host(parsed.hostname or "", label=label)
    return f"https://{host}"


def validate_discord_webhook(raw: str) -> str:
    val = (raw or "").strip()
    if not DISCORD_WEBHOOK_RE.match(val):
        raise ProviderError(
            "Discord Webhook URL должен начинаться с https://discord.com/api/webhooks/<id>/<token>"
        )
    return val


@dataclass
class PendingOAuth:
    platform: str
    state: str
    code_verifier: str
    redirect_uri: str
    created_at: float
    extra: Dict[str, str] = field(default_factory=dict)


class OAuthStateStore:
    """Thread-safe, single-use, TTL-bounded store for OAuth state & PKCE verifiers."""

    def __init__(self, ttl_seconds: int = 600, max_entries: int = 128) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._items: Dict[str, PendingOAuth] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._items.items() if now - v.created_at > self._ttl]
        for k in expired:
            del self._items[k]
        while len(self._items) >= self._max_entries:
            oldest_key = min(self._items, key=lambda k: self._items[k].created_at)
            del self._items[oldest_key]

    def create(
        self,
        platform: str,
        redirect_uri: str,
        use_pkce: bool = True,
        extra: Optional[Dict[str, str]] = None,
    ) -> PendingOAuth:
        now = time.time()
        state = secrets.token_urlsafe(32)
        verifier = generate_pkce_pair()[0] if use_pkce else ""
        item = PendingOAuth(
            platform=platform,
            state=state,
            code_verifier=verifier,
            redirect_uri=redirect_uri,
            created_at=now,
            extra=dict(extra or {}),
        )
        with self._lock:
            self._prune_locked(now)
            self._items[state] = item
        return item

    def pop(self, platform: str, state: str) -> Optional[PendingOAuth]:
        if not state:
            return None
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            matched_key: Optional[str] = None
            for k in list(self._items.keys()):
                if secrets.compare_digest(k, state):
                    matched_key = k
                    break
            if matched_key is None:
                return None
            item = self._items.pop(matched_key)
            if item.platform != platform:
                return None
            return item


def pkce_challenge_from_verifier(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class FieldSpec:
    env_key: str
    label: str
    placeholder: str = ""
    secret: bool = False
    required_for_connect: bool = False
    default: str = ""


@dataclass(frozen=True)
class PlatformSpec:
    id: str
    name: str
    badge: str
    category: str  # "oauth", "token", "buffer"
    mode: str  # "oauth", "token", "hybrid", "buffer"
    portal_name: str
    portal_url: str
    steps: Tuple[str, ...]
    fields: Tuple[FieldSpec, ...]
    token_keys: Tuple[str, ...]
    identity_key: str = ""
    note: str = ""


PLATFORMS: Tuple[PlatformSpec, ...] = (
    PlatformSpec(
        id="youtube",
        name="YouTube (Shorts & Video)",
        badge="OAuth 2.0 + PKCE",
        category="oauth",
        mode="oauth",
        portal_name="Google Cloud Console",
        portal_url="https://console.cloud.google.com/apis/credentials",
        steps=(
            "В Google Cloud включи YouTube Data API v3 и настрой OAuth Consent Screen (добавь свой Gmail в Test users).",
            "Создай OAuth Client ID (тип Web application) и добавь Redirect URI ниже.",
            "Вставь Client ID и Client Secret → нажми «Подключить OAuth» (получим вечный refresh_token).",
        ),
        fields=(
            FieldSpec("YOUTUBE_CLIENT_ID", "Client ID", "123456-abc.apps.googleusercontent.com", False, True),
            FieldSpec("YOUTUBE_CLIENT_SECRET", "Client Secret", "GOCSPX-...", True, True),
        ),
        token_keys=("YOUTUBE_ACCESS_TOKEN", "YOUTUBE_REFRESH_TOKEN"),
        identity_key="YOUTUBE_CHANNEL_TITLE",
        note="Неаудированное приложение Google загружает видео как private до прохождения verification; на канале-владельце тесты работают сразу.",
    ),
    PlatformSpec(
        id="x",
        name="X (Twitter)",
        badge="OAuth 2.0 + PKCE",
        category="oauth",
        mode="oauth",
        portal_name="X Developer Portal",
        portal_url="https://developer.x.com/en/portal/dashboard",
        steps=(
            "Открой проект/App → User authentication settings → включи OAuth 2.0 (Read and write).",
            "Укажи Callback URI ниже (тип Native App — без секрета, или Web App — с Client Secret).",
            "Вставь Client ID (и Client Secret, если Web App) → нажми «Подключить OAuth».",
        ),
        fields=(
            FieldSpec("X_CLIENT_ID", "Client ID", "WGl...123", False, True),
            FieldSpec("X_CLIENT_SECRET", "Client Secret (опционально для Web App)", "Оставь пустым для Native/PKCE", True, False),
        ),
        token_keys=("X_ACCESS_TOKEN", "X_REFRESH_TOKEN"),
        identity_key="X_USERNAME",
        note="Запрашивает offline.access — connect.py умеет сам обновлять токен через refresh_token.",
    ),
    PlatformSpec(
        id="reddit",
        name="Reddit",
        badge="OAuth 2.0 Permanent",
        category="oauth",
        mode="oauth",
        portal_name="Reddit Apps",
        portal_url="https://www.reddit.com/prefs/apps",
        steps=(
            "Нажми «create another app…», выбери тип web app и впиши Redirect URI ниже.",
            "Client ID — короткая строка под названием приложения, Secret — поле secret.",
            "Укажи свой Reddit-ник в User-Agent и нажми «Подключить OAuth».",
        ),
        fields=(
            FieldSpec("REDDIT_CLIENT_ID", "Client ID", "aBcDeFg12345", False, True),
            FieldSpec("REDDIT_CLIENT_SECRET", "Client Secret", "secret...", True, True),
            FieldSpec(
                "REDDIT_USER_AGENT",
                "User-Agent",
                "social-hub:v1.0 (by /u/your_username)",
                False,
                True,
                default="social-hub:v1.0 (by /u/socialhub)",
            ),
        ),
        token_keys=("REDDIT_ACCESS_TOKEN", "REDDIT_REFRESH_TOKEN"),
        identity_key="REDDIT_USERNAME",
        note="Передаёт duration=permanent, чтобы получить постоянный refresh_token.",
    ),
    PlatformSpec(
        id="linkedin",
        name="LinkedIn",
        badge="OAuth 2.0 + OIDC",
        category="oauth",
        mode="oauth",
        portal_name="LinkedIn Developers",
        portal_url="https://www.linkedin.com/developers/apps",
        steps=(
            "Создай приложение, на вкладке Products добавь «Sign In with LinkedIn using OpenID Connect» и «Share on LinkedIn».",
            "На вкладке Auth добавь Redirect URI ниже и скопируй Client ID + Primary Client Secret.",
            "Вставь их сюда и нажми «Подключить OAuth» — заодно автоматически сохраним твой person URN.",
        ),
        fields=(
            FieldSpec("LINKEDIN_CLIENT_ID", "Client ID", "86abc...", False, True),
            FieldSpec("LINKEDIN_CLIENT_SECRET", "Client Secret", "WPL_AP1...", True, True),
        ),
        token_keys=("LINKEDIN_ACCESS_TOKEN",),
        identity_key="LINKEDIN_NAME",
        note="Access token LinkedIn живёт 60 дней; потом просто переподключишь в 1 клик здесь.",
    ),
    PlatformSpec(
        id="mastodon",
        name="Mastodon",
        badge="OAuth 2.0 (Авто-регистрация)",
        category="oauth",
        mode="oauth",
        portal_name="Mastodon (любой инстанс)",
        portal_url="https://mastodon.social",
        steps=(
            "Введи домен своего сервера Mastodon (по умолчанию mastodon.social).",
            "Нажми «Подключить OAuth» — скрипт САМ зарегистрирует локальное приложение на сервере и откроет окно входа.",
        ),
        fields=(
            FieldSpec("MASTODON_INSTANCE", "Сервер (инстанс)", "mastodon.social", False, True, default="mastodon.social"),
        ),
        token_keys=("MASTODON_ACCESS_TOKEN",),
        identity_key="MASTODON_USERNAME",
        note="Никаких ручных кабинетов разработчика не требуется.",
    ),
    PlatformSpec(
        id="vk",
        name="VK (ВКонтакте)",
        badge="VK ID OAuth 2.1 / Группа",
        category="oauth",
        mode="hybrid",
        portal_name="VK ID Cabinet",
        portal_url="https://id.vk.ru/about/business/go",
        steps=(
            "Вариант А (личный профиль через VK ID OAuth 2.1): создай приложение в кабинете VK ID, добавь Redirect URI ниже, вставь App ID (Client ID) → «Подключить OAuth».",
            "Вариант Б (постинг в сообщество без OAuth): Настройки сообщества → Работа с API → Ключи доступа → создай ключ и вставь ниже + ID группы → «Сохранить и проверить».",
        ),
        fields=(
            FieldSpec("VK_CLIENT_ID", "VK ID App ID (для OAuth 2.1)", "51900000", False, False),
            FieldSpec("VK_COMMUNITY_TOKEN", "Токен сообщества (опционально)", "vk1.a. ...", True, False),
            FieldSpec("VK_GROUP_ID", "ID сообщества (число, если используешь токен группы)", "123456789", False, False),
        ),
        token_keys=("VK_ACCESS_TOKEN", "VK_REFRESH_TOKEN", "VK_COMMUNITY_TOKEN"),
        identity_key="VK_USER_ID",
        note="Поддерживает PKCE S256 + device_id по спецификации VK ID OAuth 2.1.",
    ),
    PlatformSpec(
        id="telegram",
        name="Telegram (Канал)",
        badge="Bot API",
        category="token",
        mode="token",
        portal_name="@BotFather",
        portal_url="https://t.me/BotFather",
        steps=(
            "Открой @BotFather → /newbot → скопируй Bot Token.",
            "Добавь бота администратором в свой канал (с правом публикации сообщений).",
            "Вставь токен и @username канала (или числовой -100... chat_id) → «Сохранить и проверить».",
        ),
        fields=(
            FieldSpec("TELEGRAM_BOT_TOKEN", "Bot Token", "123456789:AAH...", True, True),
            FieldSpec("TELEGRAM_CHANNEL_ID", "Канал (@username или -100...)", "@duocinema", False, False),
        ),
        token_keys=("TELEGRAM_BOT_TOKEN",),
        identity_key="TELEGRAM_BOT_USERNAME",
        note="0 лимитов, мгновенный постинг текста, фото и видео.",
    ),
    PlatformSpec(
        id="bluesky",
        name="Bluesky",
        badge="AT Protocol App Password",
        category="token",
        mode="token",
        portal_name="Bluesky App Passwords",
        portal_url="https://bsky.app/settings/app-passwords",
        steps=(
            "Зайди в Settings → Privacy and Security → App Passwords → Add App Password.",
            "Вставь свой handle (например, name.bsky.social) и созданный App Password → «Сохранить и проверить».",
        ),
        fields=(
            FieldSpec("BLUESKY_HANDLE", "Handle", "yourname.bsky.social", False, True),
            FieldSpec("BLUESKY_APP_PASSWORD", "App Password", "xxxx-xxxx-xxxx-xxxx", True, True),
            FieldSpec("BLUESKY_PDS_URL", "PDS URL", "https://bsky.social", False, False, default="https://bsky.social"),
        ),
        token_keys=("BLUESKY_APP_PASSWORD",),
        identity_key="BLUESKY_HANDLE",
        note="Не используй основной пароль от аккаунта — только App Password.",
    ),
    PlatformSpec(
        id="discord",
        name="Discord (Webhook / Bot)",
        badge="Webhook / Bot API",
        category="token",
        mode="token",
        portal_name="Discord Developer Portal",
        portal_url="https://discord.com/developers/applications",
        steps=(
            "Самый быстрый путь: Настройки канала Discord → Интеграции → Вебхуки → Новый вебхук → Скопировать URL.",
            "Либо вставь Bot Token из Discord Developer Portal → «Сохранить и проверить».",
        ),
        fields=(
            FieldSpec("DISCORD_WEBHOOK_URL", "Webhook URL", "https://discord.com/api/webhooks/...", True, False),
            FieldSpec("DISCORD_BOT_TOKEN", "Bot Token (опционально)", "MTIz...", True, False),
        ),
        token_keys=("DISCORD_WEBHOOK_URL", "DISCORD_BOT_TOKEN"),
        identity_key="",
        note="Вебхук не требует OAuth и сразу публикует анонсы релизов в нужный канал.",
    ),
    PlatformSpec(
        id="buffer",
        name="Buffer Free (TikTok, Instagram Reels, Threads)",
        badge="Слой 1 — Buffer MCP",
        category="buffer",
        mode="buffer",
        portal_name="Buffer API Settings",
        portal_url="https://publish.buffer.com/settings/api",
        steps=(
            "В бесплатном кабинете Buffer подключи TikTok / Instagram Reels / Threads в 1 клик (без 2-недельного App Review у Meta/TikTok).",
            "Создай API Key на publish.buffer.com/settings/api и вставь сюда для проверки подключения к mcp.buffer.com/mcp.",
            "Для подключения в Antigravity CLI/App выполни в PowerShell команду из подсказки ниже.",
        ),
        fields=(
            FieldSpec("BUFFER_API_KEY", "Buffer API Key", "buf_...", True, True),
        ),
        token_keys=("BUFFER_API_KEY",),
        identity_key="",
        note='Команда для Antigravity MCP: agy mcp add --type http -H "Authorization: Bearer ТВОЙ_BUFFER_API_KEY" buffer https://mcp.buffer.com/mcp',
    ),
)

PLATFORMS_BY_ID: Dict[str, PlatformSpec] = {p.id: p for p in PLATFORMS}


def callback_url(platform_id: str, base_url: str = DEFAULT_BASE_URL) -> str:
    return f"{base_url.rstrip('/')}/callback/{platform_id}"


def is_connected(spec: PlatformSpec, env: Mapping[str, str]) -> bool:
    return any(bool(env.get(k, "").strip()) for k in spec.token_keys)


def masked_summary(spec: PlatformSpec, env: Mapping[str, str]) -> Dict[str, Any]:
    fields_state: Dict[str, Dict[str, Any]] = {}
    for f in spec.fields:
        raw = env.get(f.env_key, "")
        fields_state[f.env_key] = {
            "has_value": bool(raw),
            "display": mask_secret(raw) if f.secret else raw,
        }
    token_state = {
        k: {"has_value": bool(env.get(k, "")), "masked": mask_secret(env.get(k, ""))}
        for k in spec.token_keys
    }
    return {
        "id": spec.id,
        "connected": is_connected(spec, env),
        "identity": env.get(spec.identity_key, "") if spec.identity_key else "",
        "fields": fields_state,
        "tokens": token_state,
    }


# ---------------------------------------------------------------------------
# OAuth Step 1: Build authorization URL
# ---------------------------------------------------------------------------

def start_oauth(
    platform_id: str,
    env: Mapping[str, str],
    state_store: OAuthStateStore,
    base_url: str = DEFAULT_BASE_URL,
    http_client: HttpClient = default_http_client,
) -> Tuple[str, Dict[str, str]]:
    """Build OAuth redirect URL and return (auth_url, extra_env_updates_to_save)."""
    spec = PLATFORMS_BY_ID.get(platform_id)
    if spec is None or spec.mode not in ("oauth", "hybrid"):
        raise ProviderError(f"Платформа {platform_id!r} не использует OAuth-редирект")

    redirect_uri = callback_url(platform_id, base_url)
    extra_env: Dict[str, str] = {}

    if platform_id == "youtube":
        client_id = env.get("YOUTUBE_CLIENT_ID", "").strip()
        client_secret = env.get("YOUTUBE_CLIENT_SECRET", "").strip()
        if not client_id or not client_secret:
            raise ProviderError("Заполни YOUTUBE_CLIENT_ID и YOUTUBE_CLIENT_SECRET перед подключением OAuth")
        pending = state_store.create("youtube", redirect_uri, use_pkce=True)
        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/youtube.readonly",
            "access_type": "offline",
            "prompt": "consent",
            "state": pending.state,
            "code_challenge": pkce_challenge_from_verifier(pending.code_verifier),
            "code_challenge_method": "S256",
        }
        return "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(params), extra_env

    if platform_id == "x":
        client_id = env.get("X_CLIENT_ID", "").strip()
        if not client_id:
            raise ProviderError("Заполни X_CLIENT_ID перед подключением OAuth")
        pending = state_store.create("x", redirect_uri, use_pkce=True)
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "tweet.read tweet.write users.read offline.access",
            "state": pending.state,
            "code_challenge": pkce_challenge_from_verifier(pending.code_verifier),
            "code_challenge_method": "S256",
        }
        return "https://x.com/i/oauth2/authorize?" + urllib.parse.urlencode(params), extra_env

    if platform_id == "reddit":
        client_id = env.get("REDDIT_CLIENT_ID", "").strip()
        client_secret = env.get("REDDIT_CLIENT_SECRET", "").strip()
        if not client_id or not client_secret:
            raise ProviderError("Заполни REDDIT_CLIENT_ID и REDDIT_CLIENT_SECRET перед подключением OAuth")
        pending = state_store.create("reddit", redirect_uri, use_pkce=False)
        params = {
            "client_id": client_id,
            "response_type": "code",
            "state": pending.state,
            "redirect_uri": redirect_uri,
            "duration": "permanent",
            "scope": "identity submit read",
        }
        return "https://www.reddit.com/api/v1/authorize?" + urllib.parse.urlencode(params), extra_env

    if platform_id == "linkedin":
        client_id = env.get("LINKEDIN_CLIENT_ID", "").strip()
        client_secret = env.get("LINKEDIN_CLIENT_SECRET", "").strip()
        if not client_id or not client_secret:
            raise ProviderError("Заполни LINKEDIN_CLIENT_ID и LINKEDIN_CLIENT_SECRET перед подключением OAuth")
        pending = state_store.create("linkedin", redirect_uri, use_pkce=False)
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": pending.state,
            "scope": "openid profile w_member_social",
        }
        return "https://www.linkedin.com/oauth/v2/authorization?" + urllib.parse.urlencode(params), extra_env

    if platform_id == "mastodon":
        instance = validate_public_host(env.get("MASTODON_INSTANCE") or "mastodon.social", label="Mastodon инстанс")
        client_id = env.get("MASTODON_CLIENT_ID", "").strip()
        client_secret = env.get("MASTODON_CLIENT_SECRET", "").strip()
        if not client_id or not client_secret:
            # Automatic app registration on the user's Mastodon instance
            reg_body = urllib.parse.urlencode(
                {
                    "client_name": "Social Hub (Local)",
                    "redirect_uris": redirect_uri,
                    "scopes": "read:accounts write:statuses write:media",
                    "website": base_url,
                }
            ).encode("utf-8")
            resp = http_client(
                "POST",
                f"https://{instance}/api/v1/apps",
                {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                reg_body,
                DEFAULT_TIMEOUT,
            )
            if resp.status >= 400:
                raise ProviderError(f"Не удалось зарегистрировать приложение на {instance}: {_extract_error(resp)}")
            data = resp.json()
            client_id = str(data.get("client_id", "")).strip()
            client_secret = str(data.get("client_secret", "")).strip()
            if not client_id or not client_secret:
                raise ProviderError(f"Сервер {instance} не вернул client_id/client_secret")
            extra_env["MASTODON_INSTANCE"] = instance
            extra_env["MASTODON_CLIENT_ID"] = client_id
            extra_env["MASTODON_CLIENT_SECRET"] = client_secret

        pending = state_store.create("mastodon", redirect_uri, use_pkce=True, extra={"instance": instance})
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "read:accounts write:statuses write:media",
            "state": pending.state,
            "code_challenge": pkce_challenge_from_verifier(pending.code_verifier),
            "code_challenge_method": "S256",
        }
        return f"https://{instance}/oauth/authorize?" + urllib.parse.urlencode(params), extra_env

    if platform_id == "vk":
        client_id = env.get("VK_CLIENT_ID", "").strip()
        if not client_id:
            raise ProviderError("Заполни VK_CLIENT_ID (App ID из кабинета VK ID) перед подключением OAuth")
        pending = state_store.create("vk", redirect_uri, use_pkce=True)
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "vkid.personal_info wall photos video groups",
            "state": pending.state,
            "code_challenge": pkce_challenge_from_verifier(pending.code_verifier),
            "code_challenge_method": "S256",
        }
        return "https://id.vk.ru/authorize?" + urllib.parse.urlencode(params), extra_env

    raise ProviderError(f"Неподдерживаемая OAuth-платформа: {platform_id}")


# ---------------------------------------------------------------------------
# OAuth Step 2: Handle callback and exchange authorization code for tokens
# ---------------------------------------------------------------------------

def finish_oauth(
    platform_id: str,
    query: Mapping[str, str],
    env: Mapping[str, str],
    state_store: OAuthStateStore,
    http_client: HttpClient = default_http_client,
) -> Dict[str, str]:
    """Verify state, exchange authorization code, and return env updates."""
    if query.get("error"):
        desc = query.get("error_description") or query.get("error")
        raise ProviderError(f"Площадка отклонила вход: {desc}")

    state = query.get("state", "")
    code = query.get("code", "")
    pending = state_store.pop(platform_id, state)
    if pending is None:
        raise ProviderError("Неверный или просроченный OAuth state (попробуй нажать «Подключить OAuth» заново)")
    if not code:
        raise ProviderError("Площадка не вернула параметр code")

    if platform_id == "youtube":
        payload = urllib.parse.urlencode(
            {
                "code": code,
                "client_id": env.get("YOUTUBE_CLIENT_ID", "").strip(),
                "client_secret": env.get("YOUTUBE_CLIENT_SECRET", "").strip(),
                "redirect_uri": pending.redirect_uri,
                "grant_type": "authorization_code",
                "code_verifier": pending.code_verifier,
            }
        ).encode("utf-8")
        resp = http_client(
            "POST",
            "https://oauth2.googleapis.com/token",
            {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            payload,
            DEFAULT_TIMEOUT,
        )
        if resp.status >= 400:
            raise ProviderError(f"Ошибка обмена кода YouTube: {_extract_error(resp)}")
        data = resp.json()
        access = str(data.get("access_token", "")).strip()
        if not access:
            raise ProviderError("Google не вернул access_token")
        updates: Dict[str, str] = {"YOUTUBE_ACCESS_TOKEN": access}
        if data.get("refresh_token"):
            updates["YOUTUBE_REFRESH_TOKEN"] = str(data["refresh_token"]).strip()
        return updates

    if platform_id == "x":
        client_id = env.get("X_CLIENT_ID", "").strip()
        client_secret = env.get("X_CLIENT_SECRET", "").strip()
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        form = {
            "code": code,
            "grant_type": "authorization_code",
            "client_id": client_id,
            "redirect_uri": pending.redirect_uri,
            "code_verifier": pending.code_verifier,
        }
        if client_secret:
            headers["Authorization"] = _basic_auth(client_id, client_secret)
        resp = http_client(
            "POST",
            "https://api.x.com/2/oauth2/token",
            headers,
            urllib.parse.urlencode(form).encode("utf-8"),
            DEFAULT_TIMEOUT,
        )
        if resp.status >= 400:
            raise ProviderError(f"Ошибка обмена кода X: {_extract_error(resp)}")
        data = resp.json()
        access = str(data.get("access_token", "")).strip()
        if not access:
            raise ProviderError("X не вернул access_token")
        updates = {"X_ACCESS_TOKEN": access}
        if data.get("refresh_token"):
            updates["X_REFRESH_TOKEN"] = str(data["refresh_token"]).strip()
        return updates

    if platform_id == "reddit":
        client_id = env.get("REDDIT_CLIENT_ID", "").strip()
        client_secret = env.get("REDDIT_CLIENT_SECRET", "").strip()
        user_agent = env.get("REDDIT_USER_AGENT", "").strip() or "social-hub:v1.0 (by /u/socialhub)"
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "Authorization": _basic_auth(client_id, client_secret),
            "User-Agent": user_agent,
        }
        payload = urllib.parse.urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": pending.redirect_uri,
            }
        ).encode("utf-8")
        resp = http_client("POST", "https://www.reddit.com/api/v1/access_token", headers, payload, DEFAULT_TIMEOUT)
        if resp.status >= 400:
            raise ProviderError(f"Ошибка обмена кода Reddit: {_extract_error(resp)}")
        data = resp.json()
        access = str(data.get("access_token", "")).strip()
        if not access:
            raise ProviderError("Reddit не вернул access_token")
        updates = {"REDDIT_ACCESS_TOKEN": access}
        if data.get("refresh_token"):
            updates["REDDIT_REFRESH_TOKEN"] = str(data["refresh_token"]).strip()
        return updates

    if platform_id == "linkedin":
        payload = urllib.parse.urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": pending.redirect_uri,
                "client_id": env.get("LINKEDIN_CLIENT_ID", "").strip(),
                "client_secret": env.get("LINKEDIN_CLIENT_SECRET", "").strip(),
            }
        ).encode("utf-8")
        resp = http_client(
            "POST",
            "https://www.linkedin.com/oauth/v2/accessToken",
            {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            payload,
            DEFAULT_TIMEOUT,
        )
        if resp.status >= 400:
            raise ProviderError(f"Ошибка обмена кода LinkedIn: {_extract_error(resp)}")
        data = resp.json()
        access = str(data.get("access_token", "")).strip()
        if not access:
            raise ProviderError("LinkedIn не вернул access_token")
        updates = {"LINKEDIN_ACCESS_TOKEN": access}
        if data.get("refresh_token"):
            updates["LINKEDIN_REFRESH_TOKEN"] = str(data["refresh_token"]).strip()
        return updates

    if platform_id == "mastodon":
        instance = validate_public_host(
            pending.extra.get("instance") or env.get("MASTODON_INSTANCE") or "mastodon.social",
            label="Mastodon инстанс",
        )
        payload = urllib.parse.urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "client_id": env.get("MASTODON_CLIENT_ID", "").strip(),
                "client_secret": env.get("MASTODON_CLIENT_SECRET", "").strip(),
                "redirect_uri": pending.redirect_uri,
                "scope": "read:accounts write:statuses write:media",
                "code_verifier": pending.code_verifier,
            }
        ).encode("utf-8")
        resp = http_client(
            "POST",
            f"https://{instance}/oauth/token",
            {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            payload,
            DEFAULT_TIMEOUT,
        )
        if resp.status >= 400:
            raise ProviderError(f"Ошибка обмена кода Mastodon ({instance}): {_extract_error(resp)}")
        data = resp.json()
        access = str(data.get("access_token", "")).strip()
        if not access:
            raise ProviderError("Mastodon не вернул access_token")
        return {"MASTODON_INSTANCE": instance, "MASTODON_ACCESS_TOKEN": access}

    if platform_id == "vk":
        device_id = query.get("device_id", "").strip()
        if not device_id:
            raise ProviderError("VK ID не вернул обязательный параметр device_id")
        payload = urllib.parse.urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": pending.code_verifier,
                "client_id": env.get("VK_CLIENT_ID", "").strip(),
                "device_id": device_id,
                "redirect_uri": pending.redirect_uri,
                "state": pending.state,
            }
        ).encode("utf-8")
        resp = http_client(
            "POST",
            "https://id.vk.ru/oauth2/auth",
            {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            payload,
            DEFAULT_TIMEOUT,
        )
        if resp.status >= 400:
            raise ProviderError(f"Ошибка обмена кода VK ID: {_extract_error(resp)}")
        data = resp.json()
        if data.get("error"):
            raise ProviderError(f"Ошибка VK ID: {data.get('error_description') or data.get('error')}")
        access = str(data.get("access_token", "")).strip()
        if not access:
            raise ProviderError("VK ID не вернул access_token")
        updates = {
            "VK_ACCESS_TOKEN": access,
            "VK_DEVICE_ID": device_id,
        }
        if data.get("refresh_token"):
            updates["VK_REFRESH_TOKEN"] = str(data["refresh_token"]).strip()
        if data.get("user_id") is not None:
            updates["VK_USER_ID"] = str(data["user_id"])
        return updates

    raise ProviderError(f"Неподдерживаемая OAuth-платформа: {platform_id}")


# ---------------------------------------------------------------------------
# Token Refresh helper (used automatically on 401 during ping)
# ---------------------------------------------------------------------------

def refresh_access_token(
    platform_id: str,
    env: Mapping[str, str],
    http_client: HttpClient = default_http_client,
) -> Optional[Dict[str, str]]:
    """Attempt to refresh an expired access_token. Returns updated keys or None."""
    if platform_id == "youtube":
        rt = env.get("YOUTUBE_REFRESH_TOKEN", "").strip()
        cid = env.get("YOUTUBE_CLIENT_ID", "").strip()
        csec = env.get("YOUTUBE_CLIENT_SECRET", "").strip()
        if not (rt and cid and csec):
            return None
        payload = urllib.parse.urlencode(
            {
                "client_id": cid,
                "client_secret": csec,
                "refresh_token": rt,
                "grant_type": "refresh_token",
            }
        ).encode("utf-8")
        resp = http_client(
            "POST",
            "https://oauth2.googleapis.com/token",
            {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            payload,
            DEFAULT_TIMEOUT,
        )
        if resp.status >= 400:
            return None
        data = resp.json()
        if not data.get("access_token"):
            return None
        out = {"YOUTUBE_ACCESS_TOKEN": str(data["access_token"]).strip()}
        if data.get("refresh_token"):
            out["YOUTUBE_REFRESH_TOKEN"] = str(data["refresh_token"]).strip()
        return out

    if platform_id == "x":
        rt = env.get("X_REFRESH_TOKEN", "").strip()
        cid = env.get("X_CLIENT_ID", "").strip()
        csec = env.get("X_CLIENT_SECRET", "").strip()
        if not (rt and cid):
            return None
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        if csec:
            headers["Authorization"] = _basic_auth(cid, csec)
        payload = urllib.parse.urlencode(
            {"refresh_token": rt, "grant_type": "refresh_token", "client_id": cid}
        ).encode("utf-8")
        resp = http_client("POST", "https://api.x.com/2/oauth2/token", headers, payload, DEFAULT_TIMEOUT)
        if resp.status >= 400:
            return None
        data = resp.json()
        if not data.get("access_token"):
            return None
        out = {"X_ACCESS_TOKEN": str(data["access_token"]).strip()}
        if data.get("refresh_token"):
            out["X_REFRESH_TOKEN"] = str(data["refresh_token"]).strip()
        return out

    if platform_id == "reddit":
        rt = env.get("REDDIT_REFRESH_TOKEN", "").strip()
        cid = env.get("REDDIT_CLIENT_ID", "").strip()
        csec = env.get("REDDIT_CLIENT_SECRET", "").strip()
        ua = env.get("REDDIT_USER_AGENT", "").strip() or "social-hub:v1.0 (by /u/socialhub)"
        if not (rt and cid and csec):
            return None
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "Authorization": _basic_auth(cid, csec),
            "User-Agent": ua,
        }
        payload = urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": rt}).encode("utf-8")
        resp = http_client("POST", "https://www.reddit.com/api/v1/access_token", headers, payload, DEFAULT_TIMEOUT)
        if resp.status >= 400:
            return None
        data = resp.json()
        if not data.get("access_token"):
            return None
        out = {"REDDIT_ACCESS_TOKEN": str(data["access_token"]).strip()}
        if data.get("refresh_token"):
            out["REDDIT_REFRESH_TOKEN"] = str(data["refresh_token"]).strip()
        return out

    if platform_id == "vk":
        rt = env.get("VK_REFRESH_TOKEN", "").strip()
        cid = env.get("VK_CLIENT_ID", "").strip()
        dev = env.get("VK_DEVICE_ID", "").strip()
        if not (rt and cid and dev):
            return None
        payload = urllib.parse.urlencode(
            {
                "grant_type": "refresh_token",
                "refresh_token": rt,
                "client_id": cid,
                "device_id": dev,
                "state": secrets.token_urlsafe(16),
            }
        ).encode("utf-8")
        resp = http_client(
            "POST",
            "https://id.vk.ru/oauth2/auth",
            {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            payload,
            DEFAULT_TIMEOUT,
        )
        if resp.status >= 400:
            return None
        data = resp.json()
        if not data.get("access_token"):
            return None
        out = {"VK_ACCESS_TOKEN": str(data["access_token"]).strip()}
        if data.get("refresh_token"):
            out["VK_REFRESH_TOKEN"] = str(data["refresh_token"]).strip()
        return out

    return None


# ---------------------------------------------------------------------------
# Live Ping / Connection Verification
# ---------------------------------------------------------------------------

@dataclass
class PingResult:
    ok: bool
    message: str
    identity: str = ""
    env_updates: Dict[str, str] = field(default_factory=dict)


def ping_platform(
    platform_id: str,
    env: Mapping[str, str],
    http_client: HttpClient = default_http_client,
) -> PingResult:
    """Verify credentials with the platform's live API (read-only).

    Never posts or mutates remote data. Auto-refreshes expired OAuth access_tokens.
    """
    if platform_id not in PLATFORMS_BY_ID:
        return PingResult(ok=False, message=f"Неизвестная платформа: {platform_id}")

    working_env = dict(env)
    accumulated_updates: Dict[str, str] = {}

    def _call_with_refresh(token_key: str, fn: Callable[[str], HttpResponse]) -> HttpResponse:
        tok = working_env.get(token_key, "").strip()
        if not tok:
            refreshed = refresh_access_token(platform_id, working_env, http_client=http_client)
            if refreshed:
                working_env.update(refreshed)
                accumulated_updates.update(refreshed)
                tok = working_env.get(token_key, "").strip()
        if not tok:
            raise ProviderError("Токен ещё не получен")
        resp = fn(tok)
        if resp.status == 401:
            refreshed = refresh_access_token(platform_id, working_env, http_client=http_client)
            if refreshed:
                working_env.update(refreshed)
                accumulated_updates.update(refreshed)
                tok = working_env.get(token_key, "").strip()
                resp = fn(tok)
        return resp

    try:
        if platform_id == "youtube":
            resp = _call_with_refresh(
                "YOUTUBE_ACCESS_TOKEN",
                lambda tok: http_client(
                    "GET",
                    "https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true",
                    {"Authorization": f"Bearer {tok}", "Accept": "application/json"},
                    None,
                    DEFAULT_TIMEOUT,
                ),
            )
            if resp.status >= 400:
                return PingResult(ok=False, message=_extract_error(resp), env_updates=accumulated_updates)
            items = resp.json().get("items") or []
            if items:
                title = str((items[0].get("snippet") or {}).get("title") or "YouTube Channel")
                accumulated_updates["YOUTUBE_CHANNEL_TITLE"] = title
                return PingResult(ok=True, message=f"Подключён канал: {title}", identity=title, env_updates=accumulated_updates)
            return PingResult(ok=True, message="Токен валиден (канал YouTube ещё не создан на этом Google-аккаунте)", env_updates=accumulated_updates)

        if platform_id == "x":
            resp = _call_with_refresh(
                "X_ACCESS_TOKEN",
                lambda tok: http_client(
                    "GET",
                    "https://api.x.com/2/users/me",
                    {"Authorization": f"Bearer {tok}", "Accept": "application/json"},
                    None,
                    DEFAULT_TIMEOUT,
                ),
            )
            if resp.status >= 400:
                return PingResult(ok=False, message=_extract_error(resp), env_updates=accumulated_updates)
            user = (resp.json().get("data") or {})
            uname = user.get("username") or user.get("name") or ""
            ident = f"@{uname}" if uname else "X User"
            accumulated_updates["X_USERNAME"] = ident
            return PingResult(ok=True, message=f"Подключён аккаунт: {ident}", identity=ident, env_updates=accumulated_updates)

        if platform_id == "reddit":
            ua = working_env.get("REDDIT_USER_AGENT", "").strip() or "social-hub:v1.0 (by /u/socialhub)"
            resp = _call_with_refresh(
                "REDDIT_ACCESS_TOKEN",
                lambda tok: http_client(
                    "GET",
                    "https://oauth.reddit.com/api/v1/me",
                    {"Authorization": f"Bearer {tok}", "User-Agent": ua, "Accept": "application/json"},
                    None,
                    DEFAULT_TIMEOUT,
                ),
            )
            if resp.status >= 400:
                return PingResult(ok=False, message=_extract_error(resp), env_updates=accumulated_updates)
            name = str(resp.json().get("name") or "")
            ident = f"u/{name}" if name else "Reddit User"
            accumulated_updates["REDDIT_USERNAME"] = ident
            return PingResult(ok=True, message=f"Подключён аккаунт: {ident}", identity=ident, env_updates=accumulated_updates)

        if platform_id == "linkedin":
            tok = working_env.get("LINKEDIN_ACCESS_TOKEN", "").strip()
            if not tok:
                return PingResult(ok=False, message="Токен LinkedIn ещё не получен")
            resp = http_client(
                "GET",
                "https://api.linkedin.com/v2/userinfo",
                {"Authorization": f"Bearer {tok}", "Accept": "application/json"},
                None,
                DEFAULT_TIMEOUT,
            )
            if resp.status >= 400:
                return PingResult(ok=False, message=_extract_error(resp))
            data = resp.json()
            sub = str(data.get("sub") or "").strip()
            name = str(data.get("name") or data.get("given_name") or "LinkedIn Member").strip()
            if sub:
                accumulated_updates["LINKEDIN_PERSON_URN"] = f"urn:li:person:{sub}"
            accumulated_updates["LINKEDIN_NAME"] = name
            return PingResult(ok=True, message=f"Подключён профиль: {name}", identity=name, env_updates=accumulated_updates)

        if platform_id == "mastodon":
            tok = working_env.get("MASTODON_ACCESS_TOKEN", "").strip()
            if not tok:
                return PingResult(ok=False, message="Токен Mastodon ещё не получен")
            instance = validate_public_host(working_env.get("MASTODON_INSTANCE") or "mastodon.social", label="Mastodon инстанс")
            resp = http_client(
                "GET",
                f"https://{instance}/api/v1/accounts/verify_credentials",
                {"Authorization": f"Bearer {tok}", "Accept": "application/json"},
                None,
                DEFAULT_TIMEOUT,
            )
            if resp.status >= 400:
                return PingResult(ok=False, message=_extract_error(resp))
            acct = str(resp.json().get("acct") or resp.json().get("username") or "").strip()
            ident = f"@{acct}@{instance}" if acct and "@" not in acct else (f"@{acct}" if acct else instance)
            accumulated_updates["MASTODON_USERNAME"] = ident
            return PingResult(ok=True, message=f"Подключён аккаунт: {ident}", identity=ident, env_updates=accumulated_updates)

        if platform_id == "vk":
            notes: List[str] = []
            ident = working_env.get("VK_USER_ID", "").strip()
            if working_env.get("VK_ACCESS_TOKEN", "").strip() or working_env.get("VK_REFRESH_TOKEN", "").strip():
                cid = working_env.get("VK_CLIENT_ID", "").strip()
                resp = _call_with_refresh(
                    "VK_ACCESS_TOKEN",
                    lambda tok: http_client(
                        "POST",
                        "https://id.vk.ru/oauth2/user_info",
                        {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                        urllib.parse.urlencode({"access_token": tok, "client_id": cid}).encode("utf-8"),
                        DEFAULT_TIMEOUT,
                    ),
                )
                if resp.status >= 400:
                    return PingResult(ok=False, message=f"VK ID: {_extract_error(resp)}", env_updates=accumulated_updates)
                data = resp.json()
                if data.get("error"):
                    return PingResult(ok=False, message=f"VK ID: {data.get('error_description') or data.get('error')}", env_updates=accumulated_updates)
                user = data.get("user") or {}
                full_name = " ".join(x for x in (user.get("first_name"), user.get("last_name")) if x).strip()
                uid = str(user.get("user_id") or ident).strip()
                if uid:
                    accumulated_updates["VK_USER_ID"] = uid
                    ident = full_name or f"id{uid}"
                notes.append(f"VK ID: {ident or 'OK'}")

            comm_tok = working_env.get("VK_COMMUNITY_TOKEN", "").strip()
            if comm_tok:
                gid = working_env.get("VK_GROUP_ID", "").strip()
                params = {"access_token": comm_tok, "v": "5.199"}
                if gid:
                    params["group_id"] = gid
                resp = http_client(
                    "POST",
                    "https://api.vk.com/method/groups.getById",
                    {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                    urllib.parse.urlencode(params).encode("utf-8"),
                    DEFAULT_TIMEOUT,
                )
                if resp.status >= 400:
                    return PingResult(ok=False, message=f"VK группа: {_extract_error(resp)}", env_updates=accumulated_updates)
                data = resp.json()
                if data.get("error"):
                    err_msg = (data["error"].get("error_msg") if isinstance(data["error"], dict) else str(data["error"]))
                    return PingResult(ok=False, message=f"VK группа: {err_msg}", env_updates=accumulated_updates)
                groups = (data.get("response") or {}).get("groups") if isinstance(data.get("response"), dict) else data.get("response")
                gname = (groups[0].get("name") if isinstance(groups, list) and groups else "сообщество")
                notes.append(f"Группа: {gname}")
                if not ident:
                    ident = str(gname)

            if not notes:
                return PingResult(ok=False, message="Нет ни токена VK ID, ни токена сообщества")
            return PingResult(ok=True, message=" | ".join(notes), identity=ident, env_updates=accumulated_updates)

        if platform_id == "telegram":
            bot_token = working_env.get("TELEGRAM_BOT_TOKEN", "").strip()
            if not bot_token:
                return PingResult(ok=False, message="Укажи TELEGRAM_BOT_TOKEN от @BotFather")
            resp = http_client(
                "GET",
                f"https://api.telegram.org/bot{urllib.parse.quote(bot_token, safe=':')}/getMe",
                {"Accept": "application/json"},
                None,
                DEFAULT_TIMEOUT,
            )
            if resp.status >= 400:
                return PingResult(ok=False, message=f"Telegram getMe: {_extract_error(resp)}")
            data = resp.json()
            if not data.get("ok"):
                return PingResult(ok=False, message=f"Telegram: {data.get('description', 'невалидный токен')}")
            bot_user = (data.get("result") or {}).get("username") or "bot"
            ident = f"@{bot_user}"
            accumulated_updates["TELEGRAM_BOT_USERNAME"] = ident
            channel_id = working_env.get("TELEGRAM_CHANNEL_ID", "").strip()
            if channel_id:
                c_resp = http_client(
                    "GET",
                    f"https://api.telegram.org/bot{urllib.parse.quote(bot_token, safe=':')}/getChat?chat_id={urllib.parse.quote(channel_id)}",
                    {"Accept": "application/json"},
                    None,
                    DEFAULT_TIMEOUT,
                )
                c_data = c_resp.json() if c_resp.status < 500 else {}
                if c_resp.status >= 400 or not c_data.get("ok"):
                    desc = c_data.get("description") if isinstance(c_data, dict) else _extract_error(c_resp)
                    return PingResult(
                        ok=False,
                        message=f"Бот {ident} валиден, но не видит канал {channel_id}: {desc}",
                        identity=ident,
                        env_updates=accumulated_updates,
                    )
                title = (c_data.get("result") or {}).get("title") or channel_id
                return PingResult(
                    ok=True,
                    message=f"Бот {ident} → канал «{title}»",
                    identity=f"{ident} → {title}",
                    env_updates=accumulated_updates,
                )
            return PingResult(
                ok=True,
                message=f"Бот {ident} валиден (добавь TELEGRAM_CHANNEL_ID, чтобы проверить доступ к каналу)",
                identity=ident,
                env_updates=accumulated_updates,
            )

        if platform_id == "bluesky":
            handle = working_env.get("BLUESKY_HANDLE", "").strip().lstrip("@")
            app_pw = working_env.get("BLUESKY_APP_PASSWORD", "").strip()
            if not handle or not app_pw:
                return PingResult(ok=False, message="Укажи BLUESKY_HANDLE и BLUESKY_APP_PASSWORD")
            pds = validate_https_origin(working_env.get("BLUESKY_PDS_URL") or "https://bsky.social", label="Bluesky PDS URL")
            body = json.dumps({"identifier": handle, "password": app_pw}).encode("utf-8")
            resp = http_client(
                "POST",
                f"{pds}/xrpc/com.atproto.server.createSession",
                {"Content-Type": "application/json", "Accept": "application/json"},
                body,
                DEFAULT_TIMEOUT,
            )
            if resp.status >= 400:
                return PingResult(ok=False, message=f"Bluesky: {_extract_error(resp)}")
            data = resp.json()
            did = str(data.get("did") or "").strip()
            resolved_handle = str(data.get("handle") or handle).strip()
            if did:
                accumulated_updates["BLUESKY_DID"] = did
            accumulated_updates["BLUESKY_HANDLE"] = resolved_handle
            return PingResult(
                ok=True,
                message=f"Сессия открыта: @{resolved_handle}",
                identity=f"@{resolved_handle}",
                env_updates=accumulated_updates,
            )

        if platform_id == "discord":
            webhook_url = working_env.get("DISCORD_WEBHOOK_URL", "").strip()
            bot_token = working_env.get("DISCORD_BOT_TOKEN", "").strip()
            if not webhook_url and not bot_token:
                return PingResult(ok=False, message="Укажи Discord Webhook URL или Bot Token")
            parts: List[str] = []
            if webhook_url:
                clean_wh = validate_discord_webhook(webhook_url)
                resp = http_client("GET", clean_wh, {"Accept": "application/json", "User-Agent": "social-hub/1.0"}, None, DEFAULT_TIMEOUT)
                if resp.status >= 400:
                    return PingResult(ok=False, message=f"Webhook: {_extract_error(resp)}")
                wname = str(resp.json().get("name") or "Webhook")
                parts.append(f"Webhook «{wname}»")
            if bot_token:
                resp = http_client(
                    "GET",
                    "https://discord.com/api/v10/users/@me",
                    {"Authorization": f"Bot {bot_token}", "Accept": "application/json", "User-Agent": "social-hub/1.0"},
                    None,
                    DEFAULT_TIMEOUT,
                )
                if resp.status >= 400:
                    return PingResult(ok=False, message=f"Bot: {_extract_error(resp)}")
                uname = str(resp.json().get("username") or "Bot")
                parts.append(f"Bot @{uname}")
            joined = " | ".join(parts)
            return PingResult(ok=True, message=f"Подключено: {joined}", identity=joined)

        if platform_id == "buffer":
            api_key = working_env.get("BUFFER_API_KEY", "").strip()
            if not api_key:
                return PingResult(ok=False, message="Укажи BUFFER_API_KEY с publish.buffer.com/settings/api")
            # Lightweight MCP initialize probe against official Buffer MCP endpoint
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "social-hub", "version": "1.0"},
                    },
                }
            ).encode("utf-8")
            resp = http_client(
                "POST",
                "https://mcp.buffer.com/mcp",
                {
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                body,
                DEFAULT_TIMEOUT,
            )
            if resp.status in (401, 403):
                return PingResult(ok=False, message=f"Buffer отклонил API-ключ ({_extract_error(resp)})")
            if resp.status >= 400:
                return PingResult(ok=False, message=f"Buffer MCP: {_extract_error(resp)}")
            return PingResult(
                ok=True,
                message="Buffer API Key принят (mcp.buffer.com/mcp ответил 200 OK)",
                identity="Buffer MCP",
            )

    except ProviderError as err:
        return PingResult(ok=False, message=str(err), env_updates=accumulated_updates)

    return PingResult(ok=False, message="Проверка не реализована")
