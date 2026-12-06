"""Тесты compose_guard (T-024): каждое ослабление изоляции v0.1.0 обнаруживается.

python3 scripts/v02dev/test_compose_guard.py
Символические ссылки и каталоги — только во временном каталоге теста (синтетические).
"""

from __future__ import annotations

import copy
import os
import tempfile
import unittest

from compose_guard import arg_problems, canonical_base, path_problems, problems

GOOD = {
    "name": "nulltrace-v02dev",
    "services": {
        "backend": {
            "image": "nulltrace-backend:v02dev",
            "ports": [{"host_ip": "127.0.0.1", "published": "28000", "target": 8000}],
        },
        "frontend": {
            "image": "nulltrace-frontend:v02dev",
            "ports": [{"host_ip": "127.0.0.1", "published": "28080", "target": 8080}],
        },
        "migrate": {"image": "nulltrace-backend:v02dev", "network_mode": "none"},
    },
    "secrets": {"zap_api_key": {"file": "/w/lab/.secrets-v02dev/zap_api_key"}},
    "volumes": {"data": {"name": "nulltrace-v02dev_data"}},
    "networks": {"app": {"name": "nulltrace-v02dev_app"}},
}


def mutate(path: tuple[str, ...], value: object, cfg: dict | None = None) -> dict:
    cfg = copy.deepcopy(cfg or GOOD)
    node = cfg
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return cfg


class GuardTest(unittest.TestCase):
    def test_good(self) -> None:
        self.assertEqual(problems(GOOD), [])

    def test_weakenings_detected(self) -> None:
        cases = {
            "project": mutate(("name",), "nulltrace"),
            "dev tag": mutate(("services", "backend", "image"), "nulltrace-backend:dev"),
            "no image": mutate(("services", "migrate"), {}),
            "stable port": mutate(
                ("services", "backend", "ports"),
                [{"host_ip": "127.0.0.1", "published": "8000", "target": 8000}],
            ),
            "all interfaces": mutate(
                ("services", "frontend", "ports"),
                [{"host_ip": "0.0.0.0", "published": "28080", "target": 8080}],  # noqa: S104
            ),
            "stable secrets": mutate(
                ("secrets", "zap_api_key", "file"), "/w/lab/.secrets/zap_api_key"
            ),
            "external volume": mutate(
                ("volumes", "data"), {"external": True, "name": "nulltrace_data"}
            ),
            "volume bind via driver_opts": mutate(
                ("volumes", "data"),
                {"driver_opts": {"type": "none", "o": "bind", "device": "/srv/x"}},
            ),
            "volume driver": mutate(("volumes", "data"), {"driver": "custom"}),
            "foreign network": mutate(("networks", "app"), {"name": "nulltrace_app"}),
            "container_name": mutate(
                ("services", "backend", "container_name"), "nulltrace-backend-1"
            ),
            "network_mode host": mutate(("services", "backend", "network_mode"), "host"),
            "network_mode container": mutate(
                ("services", "backend", "network_mode"), "container:nulltrace-backend-1"
            ),
            "privileged": mutate(("services", "backend", "privileged"), True),
            "pid host": mutate(("services", "backend", "pid"), "host"),
            "volumes_from": mutate(
                ("services", "backend", "volumes_from"), ["container:nulltrace-backend-1"]
            ),
            "docker socket": mutate(
                ("services", "backend", "volumes"),
                [{"type": "bind", "source": "/var/run/docker.sock", "target": "/s"}],
            ),
        }
        for label, cfg in cases.items():
            with self.subTest(label):
                self.assertTrue(problems(cfg), label)


WEB_MOUNT = {"type": "volume", "source": "web-socket", "target": "/run/nulltrace-web"}


def web_mode(name: str = "nulltrace-v02dev-area-catalog_web-socket", **extra: object) -> dict:
    """Режим web (T-027 §8): внешний volume сокета области, только у backend."""
    cfg = mutate(("services", "backend", "volumes"), [WEB_MOUNT])
    cfg["volumes"]["web-socket"] = {"external": True, "name": name, **extra}
    return cfg


class WebSocketVolumeTest(unittest.TestCase):
    def test_area_socket_allowed_for_backend(self) -> None:
        self.assertEqual(problems(web_mode()), [])
        self.assertEqual(problems(web_mode("nulltrace-v02dev-area-helpdesk_web-socket")), [])

    def test_weakenings_detected(self) -> None:
        cases = {
            "volume v0.1.0": web_mode("nulltrace_lab-socket"),
            "чужая область": web_mode("nulltrace-v02dev-area-weak_web-socket"),
            "чужой volume области": web_mode("nulltrace-v02dev-area-catalog_data"),
            "без имени": web_mode(""),
            "driver_opts": web_mode(driver_opts={"type": "none", "o": "bind", "device": "/x"}),
            "frontend": mutate(("services", "frontend", "volumes"), [WEB_MOUNT], web_mode()),
            "другое имя ключа": mutate(
                ("volumes", "sock"),
                {"external": True, "name": "nulltrace-v02dev-area-catalog_web-socket"},
            ),
        }
        for label, cfg in cases.items():
            with self.subTest(label):
                self.assertTrue(problems(cfg), label)


class CanonicalPathTest(unittest.TestCase):
    """Канонические пути: ссылки разрешаются, сравнение — с каталогами внутри корня."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = os.path.realpath(self.tmp.name)
        self.root = os.path.join(base, "root")
        self.outside = os.path.join(base, "outside")
        for d in ("lab/.secrets-v02dev", "web/.secrets-v02dev", "backups-v02dev/sub", "backups"):
            os.makedirs(os.path.join(self.root, d))
        os.makedirs(self.outside)
        for name in ("zap_api_key", "real"):
            with open(os.path.join(self.root, "lab/.secrets-v02dev", name), "w") as fh:
                fh.write("synthetic")
        with open(os.path.join(self.outside, "zap_api_key"), "w") as fh:
            fh.write("synthetic")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def cfg_secret(self, path: str) -> dict:
        return mutate(("secrets", "zap_api_key", "file"), path)

    def test_secret_inside_ok(self) -> None:
        cfg = self.cfg_secret(os.path.join(self.root, "lab/.secrets-v02dev/zap_api_key"))
        self.assertEqual(problems(cfg, self.root), [])

    def test_secret_file_symlink_outside(self) -> None:
        link = os.path.join(self.root, "lab/.secrets-v02dev/linked")
        os.symlink(os.path.join(self.outside, "zap_api_key"), link)
        self.assertTrue(problems(self.cfg_secret(link), self.root))

    def test_secret_dir_is_symlink(self) -> None:
        web = os.path.join(self.root, "web/.secrets-v02dev")
        os.rmdir(web)
        os.symlink(self.outside, web)
        cfg = self.cfg_secret(os.path.join(self.root, "lab/.secrets-v02dev/zap_api_key"))
        self.assertTrue(problems(cfg, self.root))

    def test_secret_parent_component_symlink(self) -> None:
        """L1a: КОРЕНЬ/web — ссылка наружу; сам КОРЕНЬ/web/.secrets-v02dev ссылкой не является."""
        web = os.path.join(self.root, "web")
        outside_web = os.path.join(self.outside, "web")
        os.makedirs(os.path.join(outside_web, ".secrets-v02dev"))
        with open(os.path.join(outside_web, ".secrets-v02dev", "zap_api_key"), "w") as fh:
            fh.write("synthetic")
        os.rmdir(os.path.join(web, ".secrets-v02dev"))
        os.rmdir(web)
        os.symlink(outside_web, web)
        self.assertFalse(os.path.islink(os.path.join(web, ".secrets-v02dev")))
        inside = self.cfg_secret(os.path.join(self.root, "lab/.secrets-v02dev/zap_api_key"))
        via_parent = self.cfg_secret(os.path.join(web, ".secrets-v02dev/zap_api_key"))
        self.assertTrue(problems(inside, self.root))  # каталог web/.secrets-v02dev вне корня
        self.assertTrue(problems(via_parent, self.root))

    def test_canonical_base_parent_symlink(self) -> None:
        os.symlink(self.outside, os.path.join(self.root, "lab/escape"))
        os.makedirs(os.path.join(self.outside, "deep"))
        _, err = canonical_base(self.root, "lab/escape/deep")
        self.assertIsNotNone(err)
        _, ok = canonical_base(self.root, "lab/.secrets-v02dev")
        self.assertIsNone(ok)
        self.assertTrue(path_problems(self.root, "lab/escape/deep", "lab/escape/deep"))

    def test_backup_base_parent_symlink(self) -> None:
        """Корень worktree, заданный через ссылку, допустим: сравнение — с каноническим корнем."""
        alias = os.path.join(os.path.dirname(self.root), "alias")
        os.symlink(self.root, alias)
        self.assertEqual(path_problems(alias, "backups-v02dev", "backups-v02dev"), [])
        cfg = self.cfg_secret(os.path.join(alias, "lab/.secrets-v02dev/zap_api_key"))
        self.assertEqual(problems(cfg, alias), [])

    def test_secret_traversal(self) -> None:
        path = os.path.join(self.root, "lab/.secrets-v02dev/../.secrets/zap_api_key")
        self.assertTrue(problems(self.cfg_secret(path), self.root))

    def test_bind_mounts(self) -> None:
        base = self.cfg_secret(os.path.join(self.root, "lab/.secrets-v02dev/zap_api_key"))
        inside = mutate(
            ("services", "backend", "volumes"),
            [{"type": "bind", "source": os.path.join(self.root, "lab"), "target": "/x"}],
            base,
        )
        outside = mutate(
            ("services", "backend", "volumes"),
            [{"type": "bind", "source": self.outside, "target": "/x"}],
            base,
        )
        link = os.path.join(self.root, "lab/escape")
        os.symlink(self.outside, link)
        via_link = mutate(
            ("services", "backend", "volumes"),
            [{"type": "bind", "source": link, "target": "/x"}],
            base,
        )
        self.assertEqual(problems(inside, self.root), [])
        self.assertTrue(problems(outside, self.root))
        self.assertTrue(problems(via_link, self.root))

    def test_backup_paths(self) -> None:
        ok = ["backups-v02dev", "backups-v02dev/sub", "./backups-v02dev/sub/../"]
        bad = ["backups", "backups-v02dev/../backups", self.outside, "/", "."]
        for p in ok:
            with self.subTest(p):
                self.assertEqual(path_problems(self.root, "backups-v02dev", p), [])
        for p in bad:
            with self.subTest(p):
                self.assertTrue(path_problems(self.root, "backups-v02dev", p))
        link = os.path.join(self.root, "backups-v02dev/sub/to-stable")
        os.symlink(os.path.join(self.root, "backups"), link)
        self.assertTrue(path_problems(self.root, "backups-v02dev", link))

    def test_backup_base_is_symlink(self) -> None:
        base = os.path.join(self.root, "backups-v02dev")
        os.rename(base, os.path.join(self.root, "moved"))
        os.symlink(os.path.join(self.root, "backups"), base)
        self.assertTrue(path_problems(self.root, "backups-v02dev", "backups-v02dev"))


class ArgsTest(unittest.TestCase):
    def test_allowed(self) -> None:
        for args in (
            ["up", "--build", "--detach", "--wait", "--wait-timeout", "120"],
            ["up", "-d", "backend"],
            ["down", "--volumes", "--remove-orphans"],
            ["ps"],
            ["ps", "--format", "json"],
            ["logs", "--tail", "50", "backend"],
            ["logs", "--tail=50"],
            ["build", "--no-cache", "frontend"],
            ["config", "--images"],
            ["stop", "-t", "5", "backend"],
        ):
            with self.subTest(args):
                self.assertEqual(arg_problems(GOOD, args), [])

    def test_refused(self) -> None:
        for args in (
            [],
            ["-p", "nulltrace", "ps"],
            ["--project-name=nulltrace", "ps"],
            ["ps", "-p", "nulltrace"],
            ["up", "--project-directory", "/srv"],
            ["config", "--env-file", "x.env"],
            ["up", "--env-file=x.env"],
            ["up", "-f", "compose.yaml"],
            ["up", "--file=compose.yaml"],
            ["up", "--profile", "x"],
            ["up", "--scale", "backend=2"],
            ["run", "backend"],
            ["run", "-v", "/srv:/x", "backend"],
            ["create"],
            ["cp", "a", "b"],
            ["exec", "backend", "sh"],
            ["up", "nosuchservice"],
            ["down", "backend"],
            ["build", "--build-arg", "X=1"],
            ["logs", "--tail"],
            ["pull"],
            ["push"],
        ):
            with self.subTest(args):
                self.assertTrue(arg_problems(GOOD, args))


if __name__ == "__main__":
    unittest.main()
