"""Манифесты `web-stand/1` в backend (T-026): строгая проверка, digest, реестр, проекция API.

Backend, инструмент оператора `web/tools/stand_manifest.py` (T-024) и веб-исполнитель используют
единую реализацию `nulltrace_webcore.manifest` (T-027). Тест проверяет, что backend и инструмент
действительно подключают её одинаково: стенды проекта и набор отклоняемых вариантов.
Данные вымышленные.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from nulltrace.config import Settings
from nulltrace.db.migrate import upgrade
from nulltrace.main import create_app
from nulltrace.web.manifest import ManifestError, ManifestRegistry, load_file, parse

ROOT = Path(__file__).resolve().parents[2]
STANDS = ROOT / "web" / "stands"
TOOL = ROOT / "web" / "tools" / "stand_manifest.py"


def _tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("stand_manifest_tool", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclass(slots=True) ищет модуль в sys.modules
    spec.loader.exec_module(module)
    return module


tool = _tool()


def _doc(stand: str) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads((STANDS / stand / "manifest.json").read_text("utf-8"))
    return doc


@pytest.mark.parametrize("stand", ["catalog", "helpdesk"])
def test_project_stands_match_operator_tool(stand: str) -> None:
    doc = _doc(stand)
    manifest = parse(copy.deepcopy(doc))
    assert manifest.digest == tool.digest(tool.validate(copy.deepcopy(doc)))
    assert manifest.stand_id == stand
    assert [r.route_id for r in manifest.routes] == [r["route_id"] for r in doc["routes"]]
    assert (manifest.auth is not None) == (doc["auth"] is not None)


def _mutations() -> list[tuple[str, Any]]:
    """(описание, функция изменения helpdesk-манифеста) — все варианты должны отклоняться."""

    def m(fn: Any) -> Any:
        return fn

    return [
        ("unknown top field", m(lambda d: d.update(url="http://example.invalid/"))),
        ("schema", m(lambda d: d.update(schema="web-stand/2"))),
        ("stand_id upper", m(lambda d: d.update(stand_id="Helpdesk"))),
        ("ip host", m(lambda d: d["origin"].update(host="127.0.0.1"))),
        ("hex host", m(lambda d: d["origin"].update(host="0x7f000001"))),
        ("reserved host", m(lambda d: d["origin"].update(host="backend"))),
        ("scheme", m(lambda d: d["origin"].update(scheme="ftp"))),
        ("port", m(lambda d: d["origin"].update(port=0))),
        ("POST route", m(lambda d: d["routes"][0].update(method="POST"))),
        ("query in path", m(lambda d: d["routes"][0].update(path_template="/a?b=1"))),
        ("dotdot", m(lambda d: d["routes"][0].update(path_template="/a/../b"))),
        ("percent", m(lambda d: d["routes"][0].update(path_template="/a%2fb"))),
        ("secret-like segment", m(lambda d: d["routes"][0].update(path_template="/a@b"))),
        ("dup route id", m(lambda d: d["routes"].append(dict(d["routes"][0])))),
        ("auth kind", m(lambda d: d["auth"].update(kind="BASIC"))),
        ("auth slot", m(lambda d: d["auth"].update(secret_slot="Slot!"))),  # noqa: S106
        ("login method", m(lambda d: d["auth"]["login"].update(method="GET"))),
        ("status", m(lambda d: d["auth"]["verify"].update(expected_status=99))),
        ("status float", m(lambda d: d["auth"]["verify"].update(expected_status=200.0))),
        ("limits", m(lambda d: d["limits"].update(max_response_bytes=0))),
        ("no routes", m(lambda d: d.update(routes=[]))),
    ]


@pytest.mark.parametrize(("what", "mutate"), _mutations(), ids=[w for w, _ in _mutations()])
def test_invalid_manifest_rejected_like_operator_tool(what: str, mutate: Any) -> None:
    doc = _doc("helpdesk")
    mutate(doc)
    with pytest.raises(ManifestError):
        parse(copy.deepcopy(doc))
    with pytest.raises(tool.ManifestError):
        tool.validate(copy.deepcopy(doc))


def _write(directory: Path, name: str, doc: Any) -> None:
    (directory / name).write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def test_registry_loads_directory(tmp_path: Path) -> None:
    _write(tmp_path, "catalog.json", _doc("catalog"))
    _write(tmp_path, "helpdesk.json", _doc("helpdesk"))
    (tmp_path / "README.txt").write_text("не манифест", encoding="utf-8")
    registry = ManifestRegistry.from_directory(tmp_path)
    assert [m.stand_id for m in registry.all()] == ["catalog", "helpdesk"]
    assert registry.get("nosuch") is None


@pytest.mark.parametrize("case", ["invalid", "duplicate", "not-json", "too-large", "missing-dir"])
def test_registry_load_is_all_or_nothing(tmp_path: Path, case: str) -> None:
    _write(tmp_path, "catalog.json", _doc("catalog"))
    directory = tmp_path
    if case == "invalid":
        bad = _doc("helpdesk")
        bad["routes"][0]["method"] = "DELETE"
        _write(tmp_path, "helpdesk.json", bad)
    elif case == "duplicate":
        _write(tmp_path, "catalog-copy.json", _doc("catalog"))
    elif case == "not-json":
        (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    elif case == "too-large":
        (tmp_path / "big.json").write_bytes(b" " * (256 * 1024 + 1))
    else:
        directory = tmp_path / "absent"
    with pytest.raises(ManifestError):
        ManifestRegistry.from_directory(directory)


def test_app_refuses_to_start_with_invalid_manifests(tmp_path: Path, db_url: str) -> None:
    bad = _doc("catalog")
    bad["origin"]["host"] = "localhost"
    _write(tmp_path, "catalog.json", bad)
    upgrade(db_url)
    with pytest.raises(ManifestError):
        create_app(Settings(database_url=db_url, web_manifests_dir=tmp_path))


def test_parsed_manifest_has_no_origin_or_parameter_values(tmp_path: Path) -> None:
    """Backend хранит идентификаторы, методы, шаблоны и имя слота — без источника и значений."""
    path = tmp_path / "helpdesk.json"
    _write(tmp_path, "helpdesk.json", _doc("helpdesk"))
    manifest = load_file(path)
    text = repr(manifest)
    doc = _doc("helpdesk")
    assert doc["origin"]["host"] not in text
    values = [v for r in doc["routes"] for v in r["params"].values()]
    assert values and not any(f"'{v}'" in text for v in values)


# --- сырые JSON-файлы: повторяющиеся ключи, NaN/Infinity (ревью T-026 #1, M4) ------------------

RAW_VARIANTS = [
    ("dup-top", '"stand_id": "helpdesk",', '"stand_id": "other", "stand_id": "helpdesk",'),
    (
        "dup-origin-host",
        '"host": "stand-helpdesk"',
        '"host": "169.254.169.254", "host": "stand-helpdesk"',
    ),
    (
        "dup-route-method",
        '{"route_id": "home", "method": "GET"',
        '{"route_id": "home", "method": "POST", "method": "GET"',
    ),
    ("dup-auth-status", '"expected_status": 401', '"expected_status": 200, "expected_status": 401'),
    ("nan", "65536", "NaN"),
    ("infinity", "65536", "Infinity"),
    ("minus-infinity", "65536", "-Infinity"),
    ("bom", "{", "\ufeff{"),
]


def _raw_variant(tmp_path: Path, old: str, new: str) -> Path:
    text = (STANDS / "helpdesk" / "manifest.json").read_text("utf-8")
    assert text.count(old) >= 1
    path = tmp_path / "helpdesk.json"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    return path


@pytest.mark.parametrize(("what", "old", "new"), RAW_VARIANTS, ids=[v[0] for v in RAW_VARIANTS])
def test_raw_json_rejected_like_operator_tool(
    tmp_path: Path, what: str, old: str, new: str
) -> None:
    """Паритет на сырых файлах: обычный json.loads принял бы их, оба загрузчика отклоняют."""
    path = _raw_variant(tmp_path, old, new)
    if what != "bom":
        json.loads(path.read_text("utf-8"))  # стандартный разбор принимает — дефект был реальным
    with pytest.raises(ManifestError):
        load_file(path)
    with pytest.raises(tool.ManifestError):
        tool.load(str(path))
    with pytest.raises(ManifestError):
        ManifestRegistry.from_directory(tmp_path)


@pytest.mark.parametrize("stand", ["catalog", "helpdesk"])
def test_raw_project_files_load_identically(stand: str) -> None:
    path = STANDS / stand / "manifest.json"
    assert load_file(path).digest == tool.digest(tool.load(str(path)))
