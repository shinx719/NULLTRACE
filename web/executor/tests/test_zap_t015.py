"""Сверка переноса с T-015 (`lab/runner/src/lab_runner/zap.py`, Q1, шаг 2 §15).

Модуль T-015 загружается из исходников репозитория (только стандартная библиотека) и не
изменяется. Совпадать должны закреплённые версия и дополнения, лимиты, словари уровней, решение
`check_engine` и разбор находок; набор операций исполнителя — подмножество T-015 плюс тайм-аут
ZAP (§12). Отличия переноса задокументированы в T-028 §21: чтение записей по одной с `start` от 1
(E20), формат `alertRef` по §5 п. 9, находка привязывается к шагу, а не к endpoint.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from nulltrace_webexec import zap
from tests.fakezap import GATE, FakeZap, alert, proxied

T015_PATH = Path(__file__).resolve().parents[3] / "lab" / "runner" / "src" / "lab_runner" / "zap.py"


@pytest.fixture(scope="module")
def t015() -> ModuleType:
    spec = importlib.util.spec_from_file_location("t015_lab_runner_zap", T015_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses разрешают аннотации через sys.modules
    spec.loader.exec_module(module)
    return module


def test_pinned_engine_and_limits_match(t015: ModuleType) -> None:
    assert zap.EXPECTED_VERSION == t015.EXPECTED_VERSION
    assert zap.EXPECTED_ADDONS == t015.EXPECTED_ADDONS
    assert zap.API_TIMEOUT_S == t015.API_TIMEOUT_S
    assert zap.MAX_RESPONSE_BYTES == t015.MAX_RESPONSE_BYTES
    assert zap.PAGE_SIZE == t015.PAGE_SIZE
    assert zap.MAX_RAW_BYTES == t015.MAX_RAW_BYTES
    assert zap.MAX_FINDINGS == t015.MAX_FINDINGS
    assert zap.MAX_MESSAGES == t015.MAX_ENDPOINTS
    assert zap.MESSAGE_TYPE_PROXIED == t015.MESSAGE_TYPE_PROXIED
    assert zap.RISKS == t015.RISKS
    assert zap.CONFIDENCES == t015.CONFIDENCES


def test_allowed_operations_are_t015_plus_timeout_and_upstream(t015: ModuleType) -> None:
    extra = {
        "core/action/setOptionTimeoutInSecs",
        "core/view/optionTimeoutInSecs",
        # T-028 §28.7.8 п. 6: upstream-прокси — gate
        "network/action/setHttpProxy",
        "network/action/setHttpProxyEnabled",
        "network/view/getHttpProxy",
        "network/view/isHttpProxyEnabled",
        "network/view/getHttpProxyExclusions",
        "alert/action/deleteAllAlerts",  # T-030 §5: находки по фазам
    }
    assert extra == zap.ALLOWED_API_PATHS - t015.ALLOWED_API_PATHS
    assert t015.ALLOWED_API_PATHS <= zap.ALLOWED_API_PATHS


def _engine_case(case: str) -> FakeZap:
    fz = FakeZap()
    if case == "version":
        fz.version = "2.16.0"
    elif case == "ascan":
        fz.scanners = [{"id": "40012"}]
    return fz


@pytest.mark.parametrize("case", ["ok", "version", "ascan", "addon-extra", "addon-missing"])
def test_check_engine_decision_matches(
    t015: ModuleType, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tests.fakezap as fake

    addons = list(fake.ADDONS)
    if case == "addon-extra":
        addons.append({"id": "ascanrules", "version": "70.0.0"})
    elif case == "addon-missing":
        addons = addons[1:]
    monkeypatch.setattr(fake, "ADDONS", addons)

    def decide(check: Any) -> bool:
        try:
            check()
        except Exception:  # сравниваются только решения
            return False
        return True

    ours = decide(lambda: zap.check_engine(_engine_case(case)))
    lab = t015.ZapAnalyzer(_engine_case(case), "http://zap:8090", "http://stand:8080")
    assert ours == decide(lab.check_engine) == (case == "ok")


ALERTS = [
    alert(0, 1, "10020-1"),
    alert(1, 1, "10038", risk="Low", cwe="693"),
    alert(2, 1, "10020-1"),
    alert(3, 1, "10021", confidence="False Positive"),
    alert(4, 1, "10015", risk="Informational", confidence="Low", cwe="-1"),
    alert(5, 1, "10202", risk="High", confidence="Confirmed", cwe="0"),
]


def _t015_findings(t015: ModuleType, alerts: list[dict[str, Any]]) -> set[tuple[Any, ...]]:
    fz = FakeZap()
    fz.alerts = alerts
    lab = t015.ZapAnalyzer(fz, "http://zap:8090", "http://172.30.0.2:8080")
    ctx = t015.AnalysisContext(base_url="http://172.30.0.2:8080")
    endpoint = t015.EndpointObs("GET", "/items/7", 200)
    found = lab._alerts(ctx, len(alerts), {"1": endpoint})
    return {(f.rule_ref, f.plugin_id, f.risk, f.confidence, f.cwe) for f in found}


def _our_findings(alerts: list[dict[str, Any]]) -> set[tuple[Any, ...]]:
    fz = FakeZap()
    fz.messages = [proxied(1, "/items/7")]
    fz.alerts = alerts
    analyzer = zap.ZapAnalyzer(fz, stand="172.30.0.2", port=8080, host="catalog", upstream=GATE)
    found = analyzer._alerts(len(alerts), {1: 0})
    return {(f.rule_ref, f.plugin_id, f.risk, f.confidence, f.cwe) for f in found}


def test_findings_match(t015: ModuleType) -> None:
    ours = _our_findings(ALERTS)
    assert ours == _t015_findings(t015, ALERTS)
    assert len(ours) == 4  # точный повтор схлопнут, ложное срабатывание пропущено


@pytest.mark.parametrize(
    "bad",
    [
        {"risk": "Critical"},
        {"confidence": "Unknown"},
        {"cweid": "abc"},
        {"pluginId": "10021"},
        {"messageId": "2"},
    ],
)
def test_invalid_findings_rejected_by_both(t015: ModuleType, bad: dict[str, str]) -> None:
    alerts = [{**alert(0, 1, "10020-1"), **bad}]
    with pytest.raises(zap.AnalysisFailedError):
        _our_findings(alerts)
    with pytest.raises(t015.AnalyzerError):
        _t015_findings(t015, alerts)
