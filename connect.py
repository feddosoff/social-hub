#!/usr/bin/env python3
"""Social Hub — Local OAuth & Token Collector (http://127.0.0.1:8787).

Zero external dependencies (Python 3.12 stdlib only).
Stores all tokens atomically in:
    ../.secrets/social.env
(or SOCIAL_HUB_ENV_FILE override).
"""

from __future__ import annotations

import argparse
import html
import json
import secrets
import sys
import threading
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from env_store import default_env_path, load_env, update_env
from oauth_providers import (
    DEFAULT_BASE_URL,
    PLATFORMS,
    PLATFORMS_BY_ID,
    HttpClient,
    OAuthStateStore,
    ProviderError,
    callback_url,
    default_http_client,
    finish_oauth,
    is_connected,
    masked_summary,
    ping_platform,
    start_oauth,
    validate_discord_webhook,
    validate_https_origin,
    validate_public_host,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
MAX_BODY_BYTES = 64 * 1024


class HubApp:
    """Application context shared by request handler threads."""

    def __init__(
        self,
        env_path: Optional[Path] = None,
        base_url: str = DEFAULT_BASE_URL,
        http_client: HttpClient = default_http_client,
    ) -> None:
        self.env_path = Path(env_path) if env_path is not None else default_env_path()
        self.base_url = base_url.rstrip("/")
        self.http_client = http_client
        self.state_store = OAuthStateStore(ttl_seconds=600)
        self.csrf_token = secrets.token_urlsafe(32)
        self.env_lock = threading.Lock()

    def allowed_hosts(self) -> set[str]:
        parsed = urllib.parse.urlsplit(self.base_url)
        port = parsed.port or 80
        return {
            f"127.0.0.1:{port}",
            f"localhost:{port}",
            f"[::1]:{port}",
        }

    def read_env(self) -> Dict[str, str]:
        with self.env_lock:
            return load_env(self.env_path)

    def write_env(self, updates: Mapping[str, Optional[str]]) -> None:
        if not updates:
            return
        with self.env_lock:
            update_env(updates, self.env_path)

    def save_platform_fields(self, platform_id: str, submitted: Mapping[str, Any]) -> Dict[str, str]:
        spec = PLATFORMS_BY_ID.get(platform_id)
        if spec is None:
            raise ProviderError(f"Неизвестная платформа: {platform_id}")
        current = self.read_env()
        updates: Dict[str, str] = {}
        for f in spec.fields:
            if f.env_key not in submitted:
                continue
            raw_val = str(submitted.get(f.env_key) or "").strip()
            # Preserve existing secret if user left password box empty
            if f.secret and raw_val == "":
                continue
            # Validate user-controlled URLs/hosts up front
            if raw_val:
                if f.env_key == "MASTODON_INSTANCE":
                    raw_val = validate_public_host(raw_val, label="Mastodon инстанс")
                elif f.env_key == "BLUESKY_PDS_URL":
                    raw_val = validate_https_origin(raw_val, label="Bluesky PDS URL")
                elif f.env_key == "DISCORD_WEBHOOK_URL":
                    raw_val = validate_discord_webhook(raw_val)
            updates[f.env_key] = raw_val
        # If Mastodon instance changed, drop old instance's auto-registered client credentials
        if (
            platform_id == "mastodon"
            and "MASTODON_INSTANCE" in updates
            and updates["MASTODON_INSTANCE"]
            and updates["MASTODON_INSTANCE"] != current.get("MASTODON_INSTANCE", "").strip().lower()
        ):
            self.write_env(
                {
                    **updates,
                    "MASTODON_CLIENT_ID": None,
                    "MASTODON_CLIENT_SECRET": None,
                    "MASTODON_ACCESS_TOKEN": None,
                    "MASTODON_USERNAME": None,
                }
            )
            return self.read_env()
        if updates:
            self.write_env(updates)
        return self.read_env()

    def disconnect_platform(self, platform_id: str) -> None:
        spec = PLATFORMS_BY_ID.get(platform_id)
        if spec is None:
            raise ProviderError(f"Неизвестная платформа: {platform_id}")
        removals: Dict[str, Optional[str]] = {k: None for k in spec.token_keys}
        if spec.identity_key:
            removals[spec.identity_key] = None
        if platform_id == "linkedin":
            removals["LINKEDIN_PERSON_URN"] = None
            removals["LINKEDIN_REFRESH_TOKEN"] = None
        if platform_id == "bluesky":
            removals["BLUESKY_DID"] = None
        if platform_id == "vk":
            removals["VK_DEVICE_ID"] = None
        self.write_env(removals)

    def status_payload(self) -> Dict[str, Any]:
        env = self.read_env()
        items = [masked_summary(spec, env) for spec in PLATFORMS]
        connected_count = sum(1 for item in items if item["connected"])
        return {
            "env_path": str(self.env_path),
            "env_exists": self.env_path.exists(),
            "connected_count": connected_count,
            "total_count": len(PLATFORMS),
            "platforms": items,
        }


def _render_dashboard_html(app: HubApp) -> str:
    env = app.read_env()
    connected_count = sum(1 for spec in PLATFORMS if is_connected(spec, env))

    cards_html: List[str] = []
    for spec in PLATFORMS:
        summary = masked_summary(spec, env)
        connected = summary["connected"]
        ident = summary["identity"]
        badge_cls = "pill ok" if connected else "pill muted"
        badge_text = f"✓ Подключено{f' ({ident})' if ident else ''}" if connected else "Не подключено"

        cb_html = ""
        if spec.mode in ("oauth", "hybrid"):
            cb = callback_url(spec.id, app.base_url)
            cb_html = (
                '<div class="cb-row">'
                '<span class="cb-label">Redirect URI:</span>'
                f'<code class="cb-uri">{html.escape(cb)}</code>'
                f'<button type="button" class="btn small ghost" data-copy="{html.escape(cb)}">Копировать</button>'
                "</div>"
            )

        steps_li = "".join(f"<li>{html.escape(step)}</li>" for step in spec.steps)

        fields_html: List[str] = []
        for f in spec.fields:
            fstate = summary["fields"][f.env_key]
            val_attr = "" if f.secret else html.escape(fstate["display"] or f.default)
            input_type = "password" if f.secret else "text"
            placeholder = (
                f"Сохранён ({fstate['display']}) — оставь пустым, чтобы не менять"
                if (f.secret and fstate["has_value"])
                else f.placeholder
            )
            saved_tag = (
                f'<span class="saved-tag">сохранён: {html.escape(fstate["display"])}</span>'
                if (f.secret and fstate["has_value"])
                else ""
            )
            fields_html.append(
                '<label class="field">'
                f'<span class="field-top"><span>{html.escape(f.label)}</span>{saved_tag}</span>'
                f'<input type="{input_type}" name="{html.escape(f.env_key)}" '
                f'value="{val_attr}" placeholder="{html.escape(placeholder)}" autocomplete="off" spellcheck="false">'
                "</label>"
            )

        actions: List[str] = []
        if spec.mode in ("oauth", "hybrid"):
            actions.append(
                f'<button type="button" class="btn primary" data-action="oauth" data-platform="{spec.id}">'
                "Подключить OAuth</button>"
            )
        if spec.mode in ("token", "hybrid", "buffer"):
            actions.append(
                f'<button type="button" class="btn {"primary" if spec.mode != "hybrid" else "secondary"}" '
                f'data-action="save-ping" data-platform="{spec.id}">Сохранить и проверить</button>'
            )
        actions.append(
            f'<button type="button" class="btn ghost" data-action="ping" data-platform="{spec.id}">Пинг</button>'
        )
        if connected:
            actions.append(
                f'<button type="button" class="btn danger" data-action="disconnect" data-platform="{spec.id}">Отключить</button>'
            )

        note_html = f'<p class="note">{html.escape(spec.note)}</p>' if spec.note else ""

        cards_html.append(
            f'<section class="card" id="card-{spec.id}" data-category="{spec.category}">'
            '<div class="card-head">'
            "<div>"
            f'<h2>{html.escape(spec.name)}</h2>'
            f'<span class="sub-badge">{html.escape(spec.badge)}</span>'
            "</div>"
            f'<span class="{badge_cls}" id="pill-{spec.id}">{html.escape(badge_text)}</span>'
            "</div>"
            '<details class="guide">'
            f'<summary>Инструкция (2–3 шага) · <a href="{html.escape(spec.portal_url)}" target="_blank" rel="noopener noreferrer">{html.escape(spec.portal_name)} ↗</a></summary>'
            f"<ol>{steps_li}</ol>"
            "</details>"
            f"{cb_html}"
            f'<form class="fields" data-form="{spec.id}">{"".join(fields_html)}</form>'
            f'<div class="actions">{"".join(actions)}</div>'
            f'<div class="msg" id="msg-{spec.id}"></div>'
            f"{note_html}"
            "</section>"
        )

    csrf_json = json.dumps(app.csrf_token)
    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Social Hub — Локальный OAuth-центр</title>
<style>
  :root {{
    --bg: #0d1117;
    --panel: #161b22;
    --panel-2: #1f2631;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #3b82f6;
    --accent-hover: #2563eb;
    --ok: #22c55e;
    --ok-bg: rgba(34, 197, 94, 0.14);
    --err: #f87171;
    --err-bg: rgba(248, 113, 113, 0.14);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.45;
  }}
  header {{
    position: sticky;
    top: 0;
    z-index: 10;
    background: rgba(13, 17, 23, 0.92);
    backdrop-filter: blur(8px);
    border-bottom: 1px solid var(--border);
    padding: 14px 24px;
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
    justify-content: space-between;
  }}
  .brand h1 {{ margin: 0; font-size: 19px; font-weight: 700; }}
  .brand .path {{ font-size: 12px; color: var(--muted); font-family: ui-monospace, Consolas, monospace; }}
  .head-right {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }}
  .counter {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 5px 12px;
    font-size: 13px;
    font-weight: 600;
  }}
  main {{ max-width: 1220px; margin: 0 auto; padding: 20px 24px 48px; }}
  .flash {{
    display: none;
    margin-bottom: 18px;
    padding: 12px 16px;
    border-radius: 10px;
    font-size: 14px;
    border: 1px solid var(--border);
  }}
  .flash.show {{ display: block; }}
  .flash.ok {{ background: var(--ok-bg); border-color: var(--ok); color: #bbf7d0; }}
  .flash.err {{ background: var(--err-bg); border-color: var(--err); color: #fecaca; }}
  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(480px, 1fr));
    gap: 16px;
  }}
  @media (max-width: 560px) {{
    .grid {{ grid-template-columns: 1fr; }}
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
    display: flex;
    flex-direction: column;
    gap: 11px;
  }}
  .card-head {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 10px;
  }}
  .card-head h2 {{ margin: 0 0 3px; font-size: 16px; }}
  .sub-badge {{
    display: inline-block;
    font-size: 11px;
    color: var(--muted);
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 2px 7px;
  }}
  .pill {{
    font-size: 12px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 999px;
    white-space: nowrap;
  }}
  .pill.ok {{ background: var(--ok-bg); color: #86efac; border: 1px solid rgba(34,197,94,0.4); }}
  .pill.muted {{ background: var(--panel-2); color: var(--muted); border: 1px solid var(--border); }}
  .guide {{
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 13px;
  }}
  .guide summary {{ cursor: pointer; color: #cbd5e1; }}
  .guide a {{ color: #60a5fa; text-decoration: none; }}
  .guide a:hover {{ text-decoration: underline; }}
  .guide ol {{ margin: 8px 0 2px; padding-left: 18px; color: var(--muted); }}
  .guide li {{ margin-bottom: 4px; }}
  .cb-row {{
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    background: var(--bg);
    border: 1px dashed var(--border);
    border-radius: 8px;
    padding: 7px 10px;
    font-size: 12px;
  }}
  .cb-label {{ color: var(--muted); }}
  .cb-uri {{
    font-family: ui-monospace, Consolas, monospace;
    color: #93c5fd;
    word-break: break-all;
    flex: 1;
  }}
  .fields {{ display: flex; flex-direction: column; gap: 9px; }}
  .field {{ display: flex; flex-direction: column; gap: 4px; font-size: 13px; }}
  .field-top {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; color: #cbd5e1; }}
  .saved-tag {{ font-size: 11px; color: #86efac; font-family: ui-monospace, Consolas, monospace; }}
  input {{
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    font-size: 13px;
    font-family: ui-monospace, Consolas, monospace;
  }}
  input:focus {{ outline: none; border-color: var(--accent); }}
  .actions {{ display: flex; gap: 8px; flex-wrap: wrap; }}
  .btn {{
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 13px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    color: var(--text);
    background: var(--panel-2);
  }}
  .btn:hover {{ filter: brightness(1.12); }}
  .btn:disabled {{ opacity: 0.5; cursor: wait; }}
  .btn.primary {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
  .btn.primary:hover {{ background: var(--accent-hover); }}
  .btn.secondary {{ background: #334155; border-color: #475569; }}
  .btn.ghost {{ background: transparent; }}
  .btn.danger {{ background: transparent; color: #fca5a5; border-color: rgba(248,113,113,0.4); }}
  .btn.small {{ padding: 4px 8px; font-size: 12px; }}
  .msg {{ font-size: 13px; min-height: 18px; }}
  .msg.ok {{ color: #86efac; }}
  .msg.err {{ color: #fca5a5; }}
  .note {{ margin: 0; font-size: 12px; color: var(--muted); word-break: break-word; }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>Social Hub · OAuth &amp; Токены</h1>
    <div class="path">Файл секретов: {html.escape(str(app.env_path))} · только localhost (127.0.0.1)</div>
  </div>
  <div class="head-right">
    <span class="counter" id="global-counter">Подключено: {connected_count} / {len(PLATFORMS)}</span>
    <button type="button" class="btn secondary" id="ping-all-btn">Проверить все подключения</button>
  </div>
</header>
<main>
  <div class="flash" id="flash-banner"></div>
  <div class="grid">
    {"".join(cards_html)}
  </div>
</main>
<script>
const CSRF_TOKEN = {csrf_json};

function setFlash(text, kind) {{
  const el = document.getElementById("flash-banner");
  if (!text) return;
  el.textContent = text;
  el.className = "flash show " + (kind === "ok" ? "ok" : "err");
}}

(function readInitialFlash() {{
  const params = new URLSearchParams(window.location.search);
  const msg = params.get("flash");
  const kind = params.get("kind") || "ok";
  if (msg) {{
    setFlash(msg, kind);
    window.history.replaceState({{}}, "", "/");
  }}
}})();

function collectFields(platformId) {{
  const form = document.querySelector('form[data-form="' + platformId + '"]');
  const out = {{}};
  if (!form) return out;
  for (const input of form.querySelectorAll("input[name]")) {{
    out[input.name] = input.value;
  }}
  return out;
}}

async function apiPost(url, payload) {{
  const resp = await fetch(url, {{
    method: "POST",
    headers: {{
      "Content-Type": "application/json",
      "X-CSRF-Token": CSRF_TOKEN
    }},
    body: JSON.stringify(payload || {{}})
  }});
  const data = await resp.json().catch(() => ({{ ok: false, message: "Ошибка ответа сервера" }}));
  if (!resp.ok && data.ok === undefined) data.ok = false;
  return data;
}}

function setCardMsg(platformId, text, ok) {{
  const el = document.getElementById("msg-" + platformId);
  if (!el) return;
  el.textContent = text || "";
  el.className = "msg " + (ok ? "ok" : "err");
}}

function setCardPill(platformId, ok, identity) {{
  const el = document.getElementById("pill-" + platformId);
  if (!el) return;
  if (ok) {{
    el.className = "pill ok";
    el.textContent = "✓ Подключено" + (identity ? " (" + identity + ")" : "");
  }} else {{
    el.className = "pill muted";
    el.textContent = "Не подключено";
  }}
}}

document.addEventListener("click", async (e) => {{
  const copyBtn = e.target.closest("[data-copy]");
  if (copyBtn) {{
    const val = copyBtn.getAttribute("data-copy");
    try {{
      await navigator.clipboard.writeText(val);
      const old = copyBtn.textContent;
      copyBtn.textContent = "Скопировано ✓";
      setTimeout(() => (copyBtn.textContent = old), 1400);
    }} catch (_) {{}}
    return;
  }}

  const btn = e.target.closest("[data-action]");
  if (!btn) return;
  const action = btn.getAttribute("data-action");
  const platformId = btn.getAttribute("data-platform");
  btn.disabled = true;
  try {{
    if (action === "oauth") {{
      setCardMsg(platformId, "Подготовка OAuth-редиректа…", true);
      const res = await apiPost("/api/oauth/start/" + platformId, {{ fields: collectFields(platformId) }});
      if (res.ok && res.auth_url) {{
        window.location.href = res.auth_url;
        return;
      }}
      setCardMsg(platformId, res.message || "Не удалось начать OAuth", false);
    }} else if (action === "save-ping") {{
      setCardMsg(platformId, "Сохраняем и проверяем…", true);
      const res = await apiPost("/api/save/" + platformId, {{ fields: collectFields(platformId), ping: true }});
      setCardMsg(platformId, res.message || (res.ok ? "OK" : "Ошибка"), !!res.ok);
      if (res.ok) {{
        setTimeout(() => window.location.reload(), 650);
      }}
    }} else if (action === "ping") {{
      setCardMsg(platformId, "Проверяем подключение…", true);
      const res = await apiPost("/api/ping/" + platformId, {{}});
      setCardMsg(platformId, res.message || (res.ok ? "OK" : "Ошибка"), !!res.ok);
      if (res.ok) setCardPill(platformId, true, res.identity || "");
    }} else if (action === "disconnect") {{
      if (!confirm("Удалить сохранённые токены этой площадки из social.env?")) return;
      const res = await apiPost("/api/disconnect/" + platformId, {{}});
      if (res.ok) window.location.reload();
      else setCardMsg(platformId, res.message || "Ошибка отключения", false);
    }}
  }} finally {{
    btn.disabled = false;
  }}
}});

document.getElementById("ping-all-btn").addEventListener("click", async (e) => {{
  const btn = e.currentTarget;
  btn.disabled = true;
  setFlash("Проверяем все подключённые площадки…", "ok");
  try {{
    const res = await apiPost("/api/ping-all", {{}});
    if (!res.results) {{
      setFlash(res.message || "Ошибка проверки", "err");
      return;
    }}
    let okCount = 0;
    let checked = 0;
    for (const item of res.results) {{
      if (item.skipped) continue;
      checked++;
      setCardMsg(item.id, item.message, !!item.ok);
      if (item.ok) {{
        okCount++;
        setCardPill(item.id, true, item.identity || "");
      }}
    }}
    if (checked === 0) {{
      setFlash("Пока нет ни одной подключённой площадки.", "err");
    }} else {{
      setFlash("Проверено площадок: " + checked + ", живых: " + okCount + ".", okCount === checked ? "ok" : "err");
    }}
  }} finally {{
    btn.disabled = false;
  }}
}});
</script>
</body>
</html>
"""


def make_handler(app: HubApp) -> type[BaseHTTPRequestHandler]:
    class SocialHubHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:  # pragma: no cover - quiet access log
            # Avoid printing query strings (may contain OAuth code/state) to stdout
            cmd = getattr(self, "command", None) or "-"
            raw_path = getattr(self, "path", None) or ""
            sys.stderr.write(f"[social-hub] {cmd} {urllib.parse.urlsplit(raw_path).path}\n")

        def _send_security_headers(self) -> None:
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            )

        def _check_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if host not in app.allowed_hosts():
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Forbidden Host header"})
                return False
            return True

        def _check_csrf_and_origin(self) -> bool:
            token = (self.headers.get("X-CSRF-Token") or "").strip()
            if not token or not secrets.compare_digest(token, app.csrf_token):
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Invalid CSRF token"})
                return False
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin:
                allowed_origins = {f"http://{h}" for h in app.allowed_hosts()}
                if origin not in allowed_origins:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Forbidden Origin"})
                    return False
            return True

        def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_security_headers()
            if status >= 400:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, status: int, html_text: str) -> None:
            body = html_text.encode("utf-8")
            self.send_response(status)
            self._send_security_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _redirect_flash(self, message: str, kind: str = "ok") -> None:
            loc = "/?" + urllib.parse.urlencode({"flash": message, "kind": kind})
            self.send_response(HTTPStatus.FOUND)
            self._send_security_headers()
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _read_json_body(self) -> Dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError as exc:
                raise ProviderError("Некорректный Content-Length") from exc
            if length < 0 or length > MAX_BODY_BYTES:
                raise ProviderError("Слишком большой запрос")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProviderError("Некорректный JSON в теле запроса") from exc
            if not isinstance(parsed, dict):
                raise ProviderError("Ожидается JSON-объект")
            return parsed

        def do_GET(self) -> None:
            if not self._check_host():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                self._send_html(HTTPStatus.OK, _render_dashboard_html(app))
                return

            if path == "/api/status":
                self._send_json(HTTPStatus.OK, app.status_payload())
                return

            if path == "/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "service": "social-hub"})
                return

            if path.startswith("/callback/"):
                platform_id = path[len("/callback/") :].strip("/")
                if platform_id not in PLATFORMS_BY_ID:
                    self._redirect_flash(f"Неизвестная OAuth-площадка: {platform_id}", kind="err")
                    return
                query = {
                    k: vals[0]
                    for k, vals in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
                    if vals
                }
                try:
                    env = app.read_env()
                    token_updates = finish_oauth(
                        platform_id,
                        query,
                        env,
                        app.state_store,
                        http_client=app.http_client,
                    )
                    app.write_env(token_updates)
                    fresh_env = app.read_env()
                    ping = ping_platform(platform_id, fresh_env, http_client=app.http_client)
                    if ping.env_updates:
                        app.write_env(ping.env_updates)
                    spec = PLATFORMS_BY_ID[platform_id]
                    if ping.ok:
                        self._redirect_flash(f"{spec.name}: ✓ {ping.message}", kind="ok")
                    else:
                        self._redirect_flash(
                            f"{spec.name}: токены сохранены, но пинг вернул предупреждение — {ping.message}",
                            kind="err",
                        )
                except ProviderError as err:
                    self._redirect_flash(f"Ошибка OAuth ({platform_id}): {err}", kind="err")
                except Exception as err:
                    self._redirect_flash(f"Внутренняя ошибка OAuth ({platform_id}): {err}", kind="err")
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Not found"})

        def do_POST(self) -> None:
            if not self._check_host():
                return
            if not self._check_csrf_and_origin():
                return
            path = urllib.parse.urlsplit(self.path).path

            try:
                body = self._read_json_body()

                if path.startswith("/api/oauth/start/"):
                    platform_id = path[len("/api/oauth/start/") :].strip("/")
                    if isinstance(body.get("fields"), dict):
                        app.save_platform_fields(platform_id, body["fields"])
                    env = app.read_env()
                    auth_url, extra_env = start_oauth(
                        platform_id,
                        env,
                        app.state_store,
                        base_url=app.base_url,
                        http_client=app.http_client,
                    )
                    if extra_env:
                        app.write_env(extra_env)
                    self._send_json(HTTPStatus.OK, {"ok": True, "auth_url": auth_url})
                    return

                if path.startswith("/api/save/"):
                    platform_id = path[len("/api/save/") :].strip("/")
                    fields = body.get("fields") if isinstance(body.get("fields"), dict) else {}
                    fresh_env = app.save_platform_fields(platform_id, fields)
                    if body.get("ping", True):
                        res = ping_platform(platform_id, fresh_env, http_client=app.http_client)
                        if res.env_updates:
                            app.write_env(res.env_updates)
                        self._send_json(
                            HTTPStatus.OK,
                            {"ok": res.ok, "message": res.message, "identity": res.identity},
                        )
                    else:
                        self._send_json(HTTPStatus.OK, {"ok": True, "message": "Сохранено"})
                    return

                if path.startswith("/api/ping/"):
                    platform_id = path[len("/api/ping/") :].strip("/")
                    env = app.read_env()
                    res = ping_platform(platform_id, env, http_client=app.http_client)
                    if res.env_updates:
                        app.write_env(res.env_updates)
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": res.ok, "message": res.message, "identity": res.identity},
                    )
                    return

                if path == "/api/ping-all":
                    env = app.read_env()
                    results = []
                    for spec in PLATFORMS:
                        if not is_connected(spec, env):
                            results.append({"id": spec.id, "skipped": True, "ok": False, "message": "Не подключено"})
                            continue
                        res = ping_platform(spec.id, env, http_client=app.http_client)
                        if res.env_updates:
                            app.write_env(res.env_updates)
                            env.update(res.env_updates)
                        results.append(
                            {
                                "id": spec.id,
                                "skipped": False,
                                "ok": res.ok,
                                "message": res.message,
                                "identity": res.identity,
                            }
                        )
                    self._send_json(HTTPStatus.OK, {"ok": True, "results": results})
                    return

                if path.startswith("/api/disconnect/"):
                    platform_id = path[len("/api/disconnect/") :].strip("/")
                    app.disconnect_platform(platform_id)
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "Токены удалены"})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Unknown endpoint"})
            except (ProviderError, ValueError) as err:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(err)})

    return SocialHubHandler


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    env_path: Optional[Path] = None,
    http_client: HttpClient = default_http_client,
) -> Tuple[ThreadingHTTPServer, HubApp]:
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("Из соображений безопасности connect.py разрешает привязку только к 127.0.0.1 / localhost")
    app = HubApp(env_path=env_path, base_url=f"http://{host}:{port}", http_client=http_client)
    server = ThreadingHTTPServer((host, port), make_handler(app))
    # Update base_url if port=0 (ephemeral port in tests)
    actual_port = server.server_address[1]
    app.base_url = f"http://{host}:{actual_port}"
    return server, app


def run_cli_check(env_path: Optional[Path] = None, http_client: HttpClient = default_http_client) -> int:
    """Check all configured platforms from CLI and print masked status table."""
    target = Path(env_path) if env_path is not None else default_env_path()
    print(f"Social Hub check · файл секретов: {target}")
    if not target.exists():
        print("Файл секретов ещё не создан. Запусти `python connect.py`, чтобы подключить соцсети через браузер.")
        return 0
    env = load_env(target)
    any_failed = False
    connected = 0
    for spec in PLATFORMS:
        if not is_connected(spec, env):
            print(f"  [ - ] {spec.id:<10} не подключено")
            continue
        connected += 1
        res = ping_platform(spec.id, env, http_client=http_client)
        if res.env_updates:
            update_env(res.env_updates, target)
            env.update(res.env_updates)
        if res.ok:
            print(f"  [OK ] {spec.id:<10} {res.message}")
        else:
            any_failed = True
            print(f"  [ERR] {spec.id:<10} {res.message}")
    print(f"Итого подключено: {connected} / {len(PLATFORMS)}")
    return 1 if any_failed else 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Social Hub — локальный OAuth-коллектор (только 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Порт localhost (по умолчанию 8787)")
    parser.add_argument("--no-browser", action="store_true", help="Не открывать браузер автоматически")
    parser.add_argument("--check", action="store_true", help="Проверить все подключённые площадки в терминале и выйти")
    parser.add_argument("--env-file", type=Path, default=None, help="Путь к social.env (по умолчанию ../.secrets/social.env)")
    args = parser.parse_args(argv)

    if args.check:
        return run_cli_check(env_path=args.env_file)

    server, app = create_server(host=DEFAULT_HOST, port=args.port, env_path=args.env_file)
    url = app.base_url
    print(f"Social Hub запущен: {url}")
    print(f"Секреты будут сохраняться в: {app.env_path}")
    print("Нажми Ctrl+C для остановки.")
    if not args.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
