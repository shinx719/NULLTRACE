"""Наблюдатель и выпуск печати `area_seal.py` (T-028 §28.7.14) без Docker: вместо CLI — сценарий,
который выдаёт строки событий из файла и живёт, пока его не остановят. Linux (`/proc`, сигналы).

    python3 web/scripts/test_area_seal.py
"""

# ruff: noqa: S603, S607 - команды теста постоянны

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import area_seal as a  # noqa: E402

CID, NET, OTHER = "c" * 64, "d" * 64, "e" * 64
AUDIT = "0b6f2f6e-7f6a-4c1b-9a43-3f1d2b8c9e10"
FAKE = """#!/bin/sh
[ "$1" = events ] || exit 9
exec tail -n +1 -f "$NT_EVENTS"
"""


def event(kind: str, action: str, actor: str, **attrs: str) -> str:
    doc = {"Type": kind, "Action": action, "Actor": {"ID": actor, "Attributes": attrs}}
    return json.dumps({**doc, "timeNano": time.time_ns()}) + "\n"


@unittest.skipUnless(Path("/proc/self/stat").exists(), "нужен Linux")
class WatchTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.events, self.log = self.dir / "events", self.dir / "log"
        self.events.touch()
        fake = self.dir / "docker"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        fp = {"participants": [{"container_id": CID}], "networks": {"stand-net": {"id": NET}}}
        (self.dir / "attest").write_text(json.dumps({"fingerprint": fp}))
        self.start(60)

    def start(self, max_s: int) -> None:
        env = {**os.environ, "PATH": f"{self.dir}:{os.environ['PATH']}"}
        env["NT_EVENTS"] = str(self.events)
        cmd = [sys.executable, str(HERE / "area_seal.py"), "watch", str(self.dir / "attest")]
        self.proc = subprocess.Popen([*cmd, str(self.log), str(max_s)], env=env)
        self.addCleanup(self.proc.wait)
        self.addCleanup(self.proc.kill)
        self.addCleanup(subprocess.run, ["pkill", "-f", str(self.events)])
        end = time.monotonic() + 10
        while not (self.log.exists() and self.log.read_bytes()) and time.monotonic() < end:
            time.sleep(0.01)  # события сценария — только после начала наблюдения

    def feed(self, *lines: str) -> None:
        with self.events.open("a") as fh:
            fh.writelines(lines)

    def barrier(self, nonce: str = "n1") -> str:
        self.feed(event("container", f"exec_create: true nt-barrier-{nonce}", CID))
        return self.wait(nonce)

    def wait(self, nonce: str = "n1") -> str:
        end = time.monotonic() + 10
        while True:
            code, text = a.status(str(self.log), nonce)
            waiting = code == 3 or text in ("observation-missing", "observation-unreadable")
            if not waiting or time.monotonic() > end:
                return text
            time.sleep(0.02)

    def test_quiet_area_is_continuous(self) -> None:
        before = time.time_ns() // 10**6
        self.feed(
            event("container", "exec_create: python3 -c health", CID),
            event("container", "exec_die", CID),
            event("container", "health_status: healthy", CID),
            event("container", "start", OTHER),  # посторонний контейнер вне сетей области
            event("network", "connect", OTHER, container=OTHER),
        )
        word, start, end = self.barrier().split()
        self.assertEqual(word, "OK")
        self.assertLessEqual(int(start), int(end))
        self.assertGreaterEqual(int(end), before)
        self.assertEqual(self.barrier("n2").split()[0], "OK")

    def test_barrier_of_another_container_or_nonce_does_not_count(self) -> None:
        self.assertEqual(self.barrier("n1").split()[0], "OK")
        self.feed(event("container", "exec_create: true nt-barrier-n2", OTHER))
        time.sleep(0.2)
        self.assertEqual(a.status(str(self.log), "n2"), (3, "WAIT"))

    def test_change_then_restore_is_detected(self) -> None:
        cases = (
            (event("container", "pause", CID), event("container", "unpause", CID)),
            (event("container", "update", CID),),
            (event("container", "die", CID), event("container", "start", CID)),
        )
        for lines in cases:
            self.feed(*lines)
        self.assertEqual(self.barrier(), "area-event")

    def test_foreign_participant_is_detected_even_after_it_left(self) -> None:
        self.feed(
            event("network", "connect", NET, container=OTHER),
            event("network", "disconnect", NET, container=OTHER),
        )
        self.assertEqual(self.barrier(), "area-event")

    def test_member_joining_a_foreign_network_is_detected(self) -> None:
        self.feed(event("network", "connect", OTHER, container=CID))
        self.assertEqual(self.barrier(), "area-event")

    def test_stream_end_is_lost(self) -> None:
        self.assertEqual(self.barrier().split()[0], "OK")
        subprocess.run(["pkill", "-f", f"tail.*{self.events}"], check=True)
        self.proc.wait(10)
        self.assertEqual(a.status(str(self.log), "n1"), (1, "observation-lost"))

    def test_killed_or_terminated_watcher_is_lost(self) -> None:
        for sig in (signal.SIGKILL, signal.SIGTERM):
            self.assertEqual(self.barrier().split()[0], "OK")
            self.proc.send_signal(sig)
            self.proc.wait(10)
            self.assertEqual(a.status(str(self.log), "n1"), (1, "observation-lost"))
            self.log.unlink()
            self.start(60)

    def test_expired_watcher_is_lost(self) -> None:
        self.barrier()
        self.proc.kill()
        self.proc.wait()
        self.log.unlink()
        self.start(1)
        self.proc.wait(10)
        self.assertEqual(a.status(str(self.log), "n1"), (1, "observation-lost"))

    def test_malformed_event_is_lost(self) -> None:
        self.feed("not json\n")
        self.assertEqual(self.wait(), "observation-lost")

    def test_log_is_never_reused(self) -> None:
        self.barrier()
        cmd = [sys.executable, str(HERE / "area_seal.py"), "watch", str(self.dir / "attest")]
        again = subprocess.run([*cmd, str(self.log), "5"], capture_output=True)
        self.assertNotEqual(again.returncode, 0)
        self.assertEqual(self.barrier("n2").split()[0], "OK")


class FileTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.attest = self.dir / "attest"
        self.attest.write_text("{}")
        sha = "sha256:" + "1" * 64
        raw = a_ticket(a.file_digest(b"{}"), sha)
        self.ticket = self.dir / "ticket"
        self.ticket.write_bytes(raw)
        self.doc: dict[str, Any] = {
            "area": "catalog",
            "stand_id": "catalog",
            "instance": AUDIT[:-1] + "1",
            "audit_id": AUDIT,
            "ticket_digest": a.file_digest(raw),
            "attestation_digest": a.file_digest(b"{}"),
            "identity_digest": sha,
            "gate_boot": AUDIT[:-1] + "2",
            "run_id": AUDIT[:-1] + "3",
            "result_digest": "sha256:" + "2" * 64,
        }

    def match(self, audit: str = AUDIT, **changes: Any) -> tuple[int, str]:
        doc = {**self.doc, **changes}
        return a.match("catalog", audit, str(self.ticket), str(self.attest), doc)

    def test_match(self) -> None:
        self.assertEqual(self.match(), (0, "OK"))
        sha = "sha256:" + "9" * 64
        for key in ("ticket_digest", "attestation_digest", "identity_digest"):
            self.assertEqual(self.match(**{key: sha}), (1, key))
        for key in ("instance", "gate_boot", "audit_id"):
            self.assertEqual(self.match(**{key: AUDIT[:-1] + "9"}), (1, key))
        self.assertEqual(self.match(AUDIT[:-1] + "9")[0], 1)
        self.attest.write_text("{ }")  # подтверждение заменено после arm
        self.assertEqual(self.match()[0], 1)
        self.ticket.unlink()
        self.assertEqual(self.match(), (1, "unavailable FileNotFoundError"))

    def test_build_and_show(self) -> None:
        out, now = self.dir / "seal", int(time.time() * 1000)
        self.assertEqual(a.show(AUDIT, str(out)), "NONE")
        for reason, want in (("-", "PASS"), ("area-event", "FAIL area-event")):
            cmd = [sys.executable, str(HERE / "area_seal.py"), "build", reason, str(now - 5)]
            subprocess.run(
                [*cmd, str(now), str(out)], input=json.dumps(self.doc).encode(), check=True
            )
            self.assertEqual(a.show(AUDIT, str(out)), want)
        self.assertEqual(a.show(AUDIT[:-1] + "9", str(out)), "OTHER")
        out.write_bytes(b"x")
        self.assertEqual(a.show(AUDIT, str(out)), "OTHER")


def a_ticket(attest: str, fingerprint: str) -> bytes:
    from nulltrace_webcore.ticket import build_ticket_v2

    addresses = {
        "stand-net": {"stand": "10.231.40.18", "gate": "10.231.40.19"},
        "zap-net": {"executor": "10.231.40.2", "zap": "10.231.40.3", "gate": "10.231.40.4"},
        "ctl-net": {"executor": "10.231.40.34", "gate": "10.231.40.35"},
    }
    return build_ticket_v2(
        ticket_id="a" * 32,
        purpose="execute",
        area="catalog",
        instance=AUDIT[:-1] + "1",
        stand_id="catalog",
        manifest_digest=fingerprint,
        attestation_digest=attest,
        fingerprint_digest=fingerprint,
        addresses=addresses,
        stand_port=8080,
        stand_mac="02:42:0a:e7:28:12",
        gate_boot=AUDIT[:-1] + "2",
        gate_container=CID,
        issued_at=int(time.time()),
        subject=(AUDIT, "sha256:" + "4" * 64),
    )


if __name__ == "__main__":
    unittest.main()
