# NULLTRACE v0.1.0 — чек-лист выпуска (T-020 §19, §20; D-024 п. 2–3)

Отметки «[x]» — выполнено и проверено на ветке `feat/T-020-release-hardening` (доказательства — в указанных
документах и в описании PR). «[ ]» — выполняется после ревью; Claude эти шаги самостоятельно не выполняет.

## A. Критерии готовности (§19)

- [x] Все требования MUST подтверждены доказательствами — `INVENTORY.md` §1.
- [x] Эталонные метрики §16 на реальном ZAP совпали (BLACK 8/8/4/17, GRAY 12/11/9/28, сравнение 8/3/0,727273 и
      17/11/0,607143/4) — `INTEGRATION_REPORT.md` §1.
- [x] Перезапуск backend во время аудита: `AUDIT_INTERRUPTED`, данные целы, новый запуск работает — §2.
- [x] REQ-040: 9 поверхностей, положительный контроль — `INTEGRATION_REPORT.md` §3.
- [x] Hardening всех 6 контейнеров по `docker inspect` + 24 искусственных ослабления — `hardening_check.py`.
- [x] Проверка безопасности платформы (45 проверок лаборатории, 41 — основной конфигурации), находки F-1…F-8
      разобраны — `SECURITY_REVIEW.md`.
- [x] Зависимости: pip-audit (3 набора) и npm audit — 0 уязвимостей; образы: исправимых HIGH/CRITICAL нет,
      13 CVE Debian без исправлений оценены по каждой записи (§4) — `SUPPLY_CHAIN.md`.
- [x] nginx frontend 1.30.8 (официальные advisories nginx.org, J2): непривилегированный режим, Trivy 0,
      Playwright `@smoke`/`@lab` — `SUPPLY_CHAIN.md` §5, `INTEGRATION_REPORT.md` §9.
- [x] Лицензия Apache-2.0, `THIRD_PARTY_NOTICES.md`, SBOM — `SUPPLY_CHAIN.md` §6.
- [x] Лимиты ресурсов всех сервисов по замерам; длительность BLACK_BOX/GRAY_BOX; пары отчётов (профиль и уровень
      рендерера), OOM 0 — `PERFORMANCE.md` (скрипты `.github/scripts/perf/`).
- [x] Офлайн-запуск из собранных образов — `INTEGRATION_REPORT.md` §7.
- [x] Резервное копирование и восстановление SQLite: проверки до замены, миграция на временной БД, откат,
      9 видов отказа без потери данных (J1) — `OPERATIONS.md` §5, `INTEGRATION_REPORT.md` §8.
- [x] Документация релиза: README, `CHANGELOG.md`, `RELEASE_NOTES_v0.1.0.md`, `OPERATIONS.md`,
      `KNOWN_LIMITATIONS.md`, D-024.
- [x] Секреты: `git diff --cached` проверен перед коммитом; Gitleaks в CI; `lab/.secrets` вне Git.
- [x] CI 7/7 на HEAD PR: `d348688`, run 47273771804.

## B. Порядок выпуска (§20, D-024 п. 2)

- [x] Ревью архитектора (ChatGPT), замечания закрыты: J1, J1a, J1b, J2, J3 CLOSED; T-020 и D-024 ACCEPTED (2026-12-04).
- [x] Разрешение владельца на merge, тег и Release (2026-12-04).
- [x] Squash merge с `--match-head-commit d348688b211eed82aac482387ec7c9dd49b0894a` → `9d12133367b0cb91e2501b36f167123c3bbe3155`.
- [x] Post-merge CI на коммите слияния — run 47275530581, 7/7.
- [x] Git tree коммита слияния совпадает с tree проверенного HEAD: `aa20a214f2500ff6e297740d313f2f0a7c9d26ce`.
- [x] Предрелизная перепроверка CVE (свежая база Trivy 2026-12-04 01:13 UTC, образы из `9d12133`): новых HIGH/CRITICAL нет,
      исправимых нет, те же 13 CVE Debian; nginx 1.30.8 — актуальная stable, новых advisories nginx.org нет.
- [x] Аннотированный тег `v0.1.0` (`e188accc687e44661ee680decc53b3c2f9fbe748`) на коммите слияния `9d12133` и
      GitHub Release https://github.com/shinx719/NULLTRACE/releases/tag/v0.1.0 (2026-12-04) с текстом
      `docs/release/RELEASE_NOTES_v0.1.0.md`. Образы не публиковались.
- [x] После выпуска: `docs/TASKS.md`, `docs/DECISIONS.md`, `docs/REQUIREMENTS.md`, `docs/HANDOFF.md`,
      `KNOWN_LIMITATIONS.md` — отдельный документационный PR.

## D. Выпуск v0.2.0 (T-032)

- [x] Матрица MUST, безопасность, обновление и откат — `ACCEPTANCE_v0.2.0.md`.
- [x] Пересборка образов, Trivy, pip-audit, npm audit, advisories nginx, SBOM — `SUPPLY_CHAIN.md` §7.
- [x] Документы: README, CHANGELOG, `RELEASE_NOTES_v0.2.0.md`, `OPERATIONS.md`, `OPERATOR_GUIDE.md`, `DEMO_v0.2.0.md`,
      `KNOWN_LIMITATIONS.md`.
- [x] Финальное ревью архитектора: GO (2026-12-28), HEAD `7974681`, CI 52219524772 — 18/18.
- [x] Разрешение владельца на merge PR #21 (2026-12-28).
- [x] Squash merge с `--match-head-commit 79746813d35c127533a704ba61db87ad2d8529ef` → `af4ad216221ba004e8ff931fa0e34e365c562c17`.
- [x] Git tree коммита слияния совпадает с tree проверенного HEAD: `1a62daf9425d3ee611aed9226dda3f23eff85531`.
- [x] Post-merge CI на коммите слияния — run 52222085995, 18/18.
- [x] Планируемая дата выпуска 28.12.2026 — `CHANGELOG.md`, README, `RELEASE_NOTES_v0.2.0.md` (документационный PR).
- [x] Merge документационного PR #22 → `19b859b81ddcc14afa3f0e6208c13af47f121999`; CI на `main` — run 52227112411, 18/18.
- [x] Разрешение владельца на тег и Release (2026-12-28).
- [x] Аннотированный тег `v0.2.0` (`a294268092ac41530f44d353ac3ff88bf3b925f4`) на `19b859b` и GitHub Release
      https://github.com/shinx719/NULLTRACE/releases/tag/v0.2.0 (2026-12-28). Образы не публиковались.
- [x] После выпуска: факт выпуска в документах — отдельный документационный PR.
- [ ] Обновление стабильного стека — отдельное решение, `OPERATIONS.md` §6 (сначала резервная копия и теги образов v0.1.0).

## C. Повторная проверка перед следующим выпуском

1. Пересобрать образы (`--pull`, обновления ОС при сборке) и повторить сканирование Trivy, pip-audit, npm audit;
   обновить SBOM.
2. На свежем стенде: `lab/scripts/lab-check.sh` (первым, F-5), затем `hardening_check.py check lab`,
   `release-e2e-check.sh`, `security-probe.sh`, `offline-check.sh`, `compose-persistence-check.sh`,
   `.github/scripts/perf/measure-reports.sh profile`; Playwright `@smoke`/`@lab`.
4. Сверить версии nginx с https://nginx.org/en/security_advisories.html (не по результатам Trivy).
5. Сверить `KNOWN_LIMITATIONS.md` и `INVENTORY.md`.
