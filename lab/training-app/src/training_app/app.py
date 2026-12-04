"""HTTP-приложение учебного профиля training-lab-v1.

Публичная область: `/`, `/about`, `/services`, `/login` (GET — форма).
Вход и выход: `POST /login` (form-urlencoded: username, password), `POST /logout`.
Закрытая область (нужна действующая сессия, иначе 401): `/account`, `/account/profile`,
`/account/documents`, `/account/documents/{doc_id}`, `/account/stats`.
Служебное: `GET /healthz`.

Учётные данные лаборатории читаются из файла секрета (D-012), в журналы не пишутся.
Сессии хранятся только в памяти процесса и истекают. Журнал доступа Uvicorn отключён.
"""

from __future__ import annotations

import hmac
import html
import json
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from training_app import PROFILE_ID, __version__
from training_app.data import COMPANY, DOCUMENTS, EMPLOYEE, SERVICES, STATS

CREDENTIALS_ENV = "LAB_CREDENTIALS_FILE"
DEFAULT_CREDENTIALS_FILE = "/run/secrets/lab_credentials"
SESSION_COOKIE = "nt_lab_session"
SESSION_TTL_S = 900
MAX_SESSIONS = 1000
MAX_FORM_BYTES = 4096


@dataclass(frozen=True, slots=True)
class LabCredentials:
    username: str
    password: str


def load_credentials(path: str | os.PathLike[str]) -> LabCredentials:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    username, password = raw.get("username"), raw.get("password")
    if (
        not isinstance(username, str)
        or not isinstance(password, str)
        or not username
        or not password
    ):
        raise ValueError("файл учётных данных лаборатории некорректен")
    return LabCredentials(username=username, password=password)


class SessionStore:
    def __init__(
        self, ttl_s: float = SESSION_TTL_S, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._ttl = ttl_s
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[str, float]] = {}

    def _now(self) -> float:
        return self._clock()

    def create(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        now = self._now()
        with self._lock:
            self._sessions = {t: v for t, v in self._sessions.items() if v[1] > now}
            if len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions, key=lambda t: self._sessions[t][1])
                del self._sessions[oldest]
            self._sessions[token] = (username, now + self._ttl)
        return token

    def user(self, token: str | None) -> str | None:
        if not token:
            return None
        with self._lock:
            item = self._sessions.get(token)
            if item is None:
                return None
            username, expires = item
            if expires <= self._now():
                del self._sessions[token]
                return None
            return username

    def delete(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._sessions.pop(token, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    doc = (
        '<!doctype html><html lang="ru"><head><meta charset="utf-8">'
        f"<title>{html.escape(title)} — {html.escape(COMPANY['name'])}</title></head>"
        f"<body><h1>{html.escape(title)}</h1>{body}"
        "<p><small>Учебная лаборатория NULLTRACE. Все данные вымышлены.</small></p></body></html>"  # noqa: RUF001 - русский текст (кириллица намеренно)
    )
    return HTMLResponse(doc, status_code=status)


def _unauthorized() -> HTMLResponse:
    return _page("Требуется вход", "<p>Доступ только для авторизованных пользователей.</p>", 401)


def create_app(credentials: LabCredentials | None = None) -> FastAPI:
    creds = credentials or load_credentials(
        os.environ.get(CREDENTIALS_ENV, DEFAULT_CREDENTIALS_FILE)
    )
    sessions = SessionStore()
    app = FastAPI(
        title="NULLTRACE Training Lab",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.sessions = sessions

    def current_user(request: Request) -> str | None:
        return sessions.user(request.cookies.get(SESSION_COOKIE))

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok", "profile": PROFILE_ID, "version": __version__})

    # --- публичная область ---------------------------------------------------------------------

    @app.get("/")
    def index() -> HTMLResponse:
        links = "".join(
            f'<li><a href="{p}">{html.escape(t)}</a></li>'
            for p, t in (("/about", "О компании"), ("/services", "Услуги"), ("/login", "Вход"))  # noqa: RUF001 - русский текст (кириллица намеренно)
        )
        return _page(COMPANY["name"], f"<ul>{links}</ul>")

    @app.get("/about")
    def about() -> HTMLResponse:
        return _page("О компании", f"<p>{html.escape(COMPANY['about'])}</p>")  # noqa: RUF001 - русский текст (кириллица намеренно)

    @app.get("/services")
    def services() -> HTMLResponse:
        items = "".join(
            f"<li>{html.escape(s['title'])} — {html.escape(s['price'])}</li>" for s in SERVICES
        )
        return _page("Каталог услуг", f"<ul>{items}</ul>")

    @app.get("/login")
    def login_form() -> HTMLResponse:
        form = (
            '<form method="post" action="/login">'
            '<label>Логин <input name="username" autocomplete="username"></label>'
            '<label>Пароль <input name="password" type="password"'
            ' autocomplete="current-password"></label>'
            '<button type="submit">Войти</button></form>'
        )
        return _page("Вход", form)

    @app.post("/login")
    async def login(request: Request) -> Response:
        body = await request.body()
        if len(body) > MAX_FORM_BYTES:
            return _page("Ошибка", "<p>Слишком большой запрос.</p>", 413)
        # Некорректное тело формы (не UTF-8, слишком много полей, повторы, не form-urlencoded)
        # отклоняется как 400 без подробностей и без журналирования содержимого.
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != (
            "application/x-www-form-urlencoded"
        ):
            return _page("Ошибка", "<p>Некорректный запрос.</p>", 400)
        try:
            form = parse_qs(body.decode("utf-8"), max_num_fields=4, strict_parsing=bool(body))
        except (UnicodeDecodeError, ValueError):
            return _page("Ошибка", "<p>Некорректный запрос.</p>", 400)
        usernames, passwords = form.get("username", []), form.get("password", [])
        if len(usernames) > 1 or len(passwords) > 1:
            return _page("Ошибка", "<p>Некорректный запрос.</p>", 400)
        username = usernames[0] if usernames else ""
        password = passwords[0] if passwords else ""
        user_ok = hmac.compare_digest(username.encode(), creds.username.encode())
        pass_ok = hmac.compare_digest(password.encode(), creds.password.encode())
        if not (user_ok and pass_ok):
            return _page("Вход", "<p>Неверный логин или пароль.</p>", 401)
        token = sessions.create(creds.username)
        response = RedirectResponse("/account", status_code=303)
        response.set_cookie(
            SESSION_COOKIE, token, max_age=SESSION_TTL_S, httponly=True, samesite="strict", path="/"
        )
        return response

    @app.post("/logout")
    def logout(request: Request) -> Response:
        sessions.delete(request.cookies.get(SESSION_COOKIE))
        response = RedirectResponse("/", status_code=303)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    # --- закрытая область ----------------------------------------------------------------------

    @app.get("/account")
    def account(request: Request) -> HTMLResponse:
        if current_user(request) is None:
            return _unauthorized()
        links = "".join(
            f'<li><a href="{p}">{html.escape(t)}</a></li>'
            for p, t in (
                ("/account/profile", "Профиль сотрудника"),
                ("/account/documents", "Документы"),
                ("/account/stats", "Внутренняя статистика"),
            )
        )
        return _page("Личный кабинет", f"<ul>{links}</ul>")

    @app.get("/account/profile")
    def profile(request: Request) -> HTMLResponse:
        if current_user(request) is None:
            return _unauthorized()
        rows = "".join(f"<li>{html.escape(k)}: {html.escape(v)}</li>" for k, v in EMPLOYEE.items())
        return _page("Профиль сотрудника", f"<ul>{rows}</ul>")

    @app.get("/account/documents")
    def documents(request: Request) -> HTMLResponse:
        if current_user(request) is None:
            return _unauthorized()
        items = "".join(
            f'<li><a href="/account/documents/{d}">{html.escape(v["title"])}</a></li>'
            for d, v in DOCUMENTS.items()
        )
        return _page("Учебные документы", f"<ul>{items}</ul>")

    @app.get("/account/documents/{doc_id}")
    def document(doc_id: str, request: Request) -> HTMLResponse:
        if current_user(request) is None:
            return _unauthorized()
        doc = DOCUMENTS.get(doc_id)
        if doc is None:
            return _page("Не найдено", "<p>Документ не найден.</p>", 404)  # noqa: RUF001 - русский текст (кириллица намеренно)
        return _page(doc["title"], f"<p>Гриф: {html.escape(doc['classification'])}</p>")

    @app.get("/account/stats")
    def stats(request: Request) -> HTMLResponse:
        if current_user(request) is None:
            return _unauthorized()
        rows = "".join(
            f"<li>{html.escape(k)}: {html.escape(str(v))}</li>" for k, v in STATS.items()
        )
        return _page("Внутренняя статистика", f"<ul>{rows}</ul>")

    return app


def app_factory() -> FastAPI:
    return create_app()
