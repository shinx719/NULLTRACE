"""T-030 §2: POST в gate — только действия аутентификации из конфигурации области."""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from typing import Any, ClassVar

from nulltrace_gate.__main__ import ConfigError, auth_actions
from tests.harness import op
from tests.test_service import Base

ACTIONS = {"login": "/login", "logout": "/logout"}
BODY = b"username=tester-MARKER&password=secret-MARKER"
FORM = "Content-Type: application/x-www-form-urlencoded\r\n"


def headers(body: bytes, extra: str = FORM) -> str:
    return f"{extra}Content-Length: {len(body)}\r\n"


class AuthBase(Base):
    core_kw: ClassVar[dict[str, Any] | None] = {"auth_actions": ACTIONS}

    def login(self, body: bytes = BODY) -> tuple[int | None, str, str]:
        code, obj, token = self.gate.permit_auth("login", "/login", body)
        self.assertEqual(code, 200, obj)
        status, _, _ = self.gate.zap(token, "/login", "POST", extra=headers(body), tail=body)
        return status, token, str(obj["permit_id"])


class AuthActionTest(AuthBase):
    def test_login_and_logout_once(self) -> None:
        g = self.gate
        status, token, pid = self.login()
        self.assertEqual(status, 200)
        self.assertEqual(g.zap(token, "/login", "POST", extra=headers(BODY), tail=BODY)[0], 403)
        self.assertEqual(g.permit_auth("login", "/login", BODY)[:2][1]["error"], "auth-used")
        code, obj, out = g.permit_auth("logout", "/logout", b"")
        self.assertEqual(code, 200, obj)
        self.assertEqual(g.zap(out, "/logout", "POST", extra=headers(b"", ""))[0], 200)
        self.assertEqual(g.permit_auth("logout", "/logout", b"")[1]["error"], "auth-used")
        self.assertEqual(self.stand.bodies, [BODY, b""])
        self.assertEqual(self.stand.connections, 2)
        events = self.finish_run()
        actions = [e.get("action") for e in events if e["ev"] == "permit"]
        self.assertEqual(actions, ["login", "logout"])
        sent = next(e for e in g.chain(pid) if e["ev"] == "upstream-request-sent")
        self.assertLess(sent["bytes"], 400)  # только заголовок

    def test_logout_requires_admitted_login(self) -> None:
        g = self.gate
        self.assertEqual(g.permit_auth("logout", "/logout", b"")[1]["error"], "auth-order")
        code, obj, token = g.permit_auth("login", "/login", BODY)
        self.assertEqual(code, 200, obj)
        # разрешение израсходовано отказом: вход стенду не передан, выход не нужен и запрещён
        self.assertEqual(g.zap(token, "/login", "POST", extra=headers(b"x"), tail=b"x")[0], 403)
        self.assertEqual(g.permit_auth("logout", "/logout", b"")[1]["error"], "auth-order")
        self.assertEqual(self.stand.connections, 0)

    def test_post_only_for_configured_actions(self) -> None:
        g = self.gate
        cases: list[tuple[str, str, dict[str, Any]]] = [
            ("иной путь", "/tickets", {}),
            ("путь другого действия", "/logout", {}),
            ("метод GET", "/login", {"method": "GET"}),
            ("PUT", "/login", {"method": "PUT"}),
        ]
        for name, path, override in cases:
            with self.subTest(name):
                code, obj, _ = g.permit_auth("login", path, BODY, **override)
                self.assertEqual((code, obj["error"]), (400, "bad-permit"))
        # POST без auth — не разрешение действия
        code, obj, _ = g.permit_auth("login", "/login", BODY)
        self.assertEqual(code, 200)
        g.call("POST", "/v1/revoke", self._revoke(obj))
        bad: list[Any] = [
            {"action": "admin", "body_len": 0, "body_mac": "0" * 64},
            {"action": "login", "body_len": 1025, "body_mac": "0" * 64},
            {"action": "login", "body_len": True, "body_mac": "0" * 64},
            {"action": "login", "body_len": 1, "body_mac": "zz"},
            {"action": "login", "body_len": 1},
            None,
        ]
        for auth in bad:
            with self.subTest(auth=auth):
                code, obj, _ = g.permit_auth("login", "/login", BODY, auth=auth)
                self.assertEqual((code, obj["error"]), (400, "bad-request"))
        self.assertEqual(self.stand.connections, 0)

    def _revoke(self, obj: dict[str, Any]) -> dict[str, Any]:
        return {"op_id": op(), "run_id": self.gate.run_id, "permit_id": obj["permit_id"]}

    def test_body_mismatch_spends_permit_without_connection(self) -> None:
        other = BODY[:-1] + b"X"
        cases: list[tuple[str, str, bytes, str]] = [
            ("иное тело той же длины", headers(other), other, "permit-mismatch"),
            ("короче", headers(b"a=1"), b"a=1", "permit-mismatch"),
            ("лишние байты", headers(BODY), BODY + b"x", "body-or-pipeline"),
            ("нет длины", FORM, BODY, "body-or-pipeline"),
            ("две длины", headers(BODY) + "Content-Length: 1\r\n", BODY, "body-or-pipeline"),
            ("chunked", FORM + "Transfer-Encoding: chunked\r\n", BODY, "body-or-pipeline"),
            ("Expect", headers(BODY) + "Expect: 100-continue\r\n", BODY, "body-or-pipeline"),
            ("не форма", headers(BODY, "Content-Type: text/plain\r\n"), BODY, "body-or-pipeline"),
            ("больше предела", headers(b"a" * 1025), b"a" * 1025, "body-or-pipeline"),
        ]
        for name, extra, tail, why in cases:
            with self.subTest(name):
                self.tearDown()
                self.setUp()
                g = self.gate
                code, obj, token = g.permit_auth("login", "/login", BODY)
                self.assertEqual(code, 200, obj)
                status, got, _ = g.zap(token, "/login", "POST", extra=extra, tail=tail)
                self.assertEqual(status, 403)
                self.assertIn(why.encode(), got)
                self.assertEqual(g.core.permits[obj["permit_id"]]["state"], "DENIED")
                self.finish_run()
                self.assertEqual(self.stand.connections, 0)

    def test_get_permit_does_not_allow_post(self) -> None:
        token, _ = self.gate.permit("/login")
        status, _, _ = self.gate.zap(token, "/login", "POST", extra=headers(BODY), tail=BODY)
        self.assertEqual(status, 403)
        self.assertEqual(self.stand.connections, 0)

    def test_body_and_mac_not_in_journal_or_ledger(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _, token, pid = self.login()
        mac = self.gate.core.permits[pid]["auth"]["body_mac"]
        out = buf.getvalue() + json.dumps(self.gate.core.events) + json.dumps(self.gate.state())
        for needle in ("MARKER", token, mac, "body_len", f'"{len(BODY)}"'):
            self.assertNotIn(needle, out)


class NoActionsTest(Base):
    def test_post_is_refused_without_configuration(self) -> None:
        code, obj, _ = self.gate.permit_auth("login", "/login", BODY)
        self.assertEqual((code, obj["error"]), (400, "bad-permit"))


class ActionsConfigTest(unittest.TestCase):
    def test_parse(self) -> None:
        self.assertEqual(auth_actions(""), {})
        self.assertEqual(auth_actions("login=/login logout=/logout"), ACTIONS)
        for bad in (
            "login=/login",
            "login=/a login=/b",
            "login=/a logout=b",
            "login=/a logout=/b?x=1",
            "login=/a logout=/b admin=/c",
            " login=/a logout=/b",
        ):
            with self.subTest(bad), self.assertRaises(ConfigError):
                auth_actions(bad)


if __name__ == "__main__":
    unittest.main()
