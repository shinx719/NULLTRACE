"""Перенос `test_gatecore.py` (§28.7.8 п. 2): весь набор тестов модели GATE-01…GATE-04 выполняется
против
ядра службы (`nulltrace_gate.core`) и эталонной проверки учёта (`nulltrace_gate.verify`).

Модуль модели подменяется ядром службы: тесты модели не копируются (единый источник), расхождение
поведения
службы и принятой модели — падение этого набора. Сам набор модели по-прежнему выполняется и против
модели (CI,
шаг «Unit tests … gate model»).
"""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path

from nulltrace_webcore import gateledger as verify

from nulltrace_gate import core

SUITE = Path(__file__).resolve().parents[3] / "docs/research/evidence/T-028-zexp/test_gatecore.py"

_shim = types.ModuleType("gatecore")
_shim.__dict__.update({k: v for k, v in vars(core).items() if not k.startswith("__")})
_shim.__dict__.update({k: v for k, v in vars(verify).items() if not k.startswith("__")})
_saved = sys.modules.get("gatecore")
sys.modules["gatecore"] = _shim
try:
    _spec = importlib.util.spec_from_file_location("gatecore_model_suite", SUITE)
    assert _spec is not None and _spec.loader is not None
    _suite = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_suite)
finally:
    if _saved is None:
        sys.modules.pop("gatecore", None)
    else:
        sys.modules["gatecore"] = _saved

for _name, _obj in vars(_suite).items():
    if (
        isinstance(_obj, type)
        and issubclass(_obj, unittest.TestCase)
        and _obj is not unittest.TestCase
    ):
        globals()[f"Service{_name}"] = _obj
del _name, _obj
