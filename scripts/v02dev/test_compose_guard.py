"""Тесты compose_guard (T-024): каждое ослабление изоляции v0.1.0 обнаруживается.

python3 -m unittest discover -s scripts/v02dev -p 'test_*.py'
"""

from __future__ import annotations

import copy
import unittest

from compose_guard import problems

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
        "migrate": {"image": "nulltrace-backend:v02dev"},
    },
    "secrets": {"zap_api_key": {"file": "/w/lab/.secrets-v02dev/zap_api_key"}},
    "volumes": {"data": {"name": "nulltrace-v02dev_data"}},
    "networks": {"app": {"name": "nulltrace-v02dev_app"}},
}


def mutate(path: tuple[str, ...], value: object) -> dict:
    cfg = copy.deepcopy(GOOD)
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
            "foreign network": mutate(("networks", "app"), {"name": "nulltrace_app"}),
        }
        for label, cfg in cases.items():
            with self.subTest(label):
                self.assertTrue(problems(cfg), label)


if __name__ == "__main__":
    unittest.main()
