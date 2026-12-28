# nulltrace-gate

Служба gate NULLTRACE v0.2.0 (T-028, контракт — `docs/architecture/T-028-web-zap.md` §28.7): единственный путь
от web-zap к стенду. Не больше одного физического обращения к стенду на каждое разрешение исполнителя; учёт
обмена, по которому исполнитель доказывает исходы О1–О6.

**Статус:** интегрирована в области `catalog` и `helpdesk` (`web/areas/*.yaml`, служба `gate`; §28.7.12):
исполнитель управляет gate по `ctl-net` (`nulltrace_webexec.egress`), `area-check` проверяет топологию, `boot`
и слушающие сокеты, `web/scripts/gate-integration-check.sh` — негативы интеграции. PR #21 не влит.

## Модули

| Модуль | Назначение |
|---|---|
| `core.py` | Состояние: прогон, разрешения, допуск, идемпотентность `op_id`, TTL 5 с, квоты, учёт с резервом (перенос модели `gatecore.py`) |
| `framing.py` | Строгая разметка ответа стенда (AG-02) |
| `proxy.py` | Путь данных `zap-net`:3128: допуск по `X-NT-Permit`, точное сопоставление, обмен со стендом в пределах `D_gate`/`B_gate`, закрытие сокетов |
| `ctl.py` | Управление `ctl-net`:3129: `gate_key`, строгий JSON, `run/begin`, `permit`, `revoke`, `run/end`, `ledger`, `state` |
| `netinfo.py` | `peer_mac` по `/proc/net/arp`, `upstream_sockets` по `/proc/net/tcp` |
| — | Проверка учёта исполнителем перенесена в `nulltrace_webcore.gateledger` (общая для исполнителя и тестов службы) |

## Конфигурация (окружение)

- `GATE_TARGET` — `<IPv4 стенда>:<порт>`; единственное назначение (частный адрес).
- `GATE_PROXY_LISTEN` — адрес gate в `zap-net` с портом 3128.
- `GATE_CTL_LISTEN` — адрес gate в `ctl-net` с портом 3129.
- `GATE_KEY_FILE` — путь к секрету `gate_key` (64 hex), по умолчанию `/run/secrets/gate_key`.

Слушающие адреса — конкретные IPv4, `0.0.0.0` не допускается.
Если конфигурация неверна, служба завершается с кодом 2.
Прокси слушает 3128 только в ACCEPTING (прогон OPEN/CLOSING); без прогона и после CLOSED — DRAINING, слушатель закрыт.
Признак неактивности для очистки — `/v1/state.quiesced`; подтверждение исполнителем — `nulltrace_webcore.gateledger.await_quiesced` (§28.7.11).

Первая строка журнала — `{"ev": "ready", "boot": …}`. События учёта, токены, ключ и тела в журнал не пишутся.

## Проверки

```
uv sync --locked
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

Сетевые тесты (`tests/test_service.py`, `tests/test_gate_s.py`) работают только в Linux.
`tests/test_verify_sync.py` сверяет `nulltrace_webcore.gateledger` с эталоном модели `gatecore.py`.
Без pytest их можно запустить так: `PYTHONPATH=src:../core/src:. python3 -m unittest tests.test_service tests.test_gate_s tests.test_verify_sync tests.test_model_suite`.
Изолированная сетевая проверка в Docker — `docs/research/evidence/T-028-zexp/exp15.sh` и `exp16.sh` (GATE-S01…S03) с образом `nulltrace-gate:v02dev`.
Образ собирается из каталога `web/`:

```
docker build -f web/gate/Dockerfile -t nulltrace-gate:v02dev web
```
