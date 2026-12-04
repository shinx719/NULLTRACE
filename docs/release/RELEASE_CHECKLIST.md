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
- [ ] CI 7/7 на HEAD PR (заполняется в описании PR после прогона).

## B. Порядок выпуска (§20, D-024 п. 2)

- [ ] Ревью архитектора (ChatGPT), замечания закрыты.
- [ ] Разрешение владельца на merge.
- [ ] Squash merge с `--match-head-commit <проверенный HEAD>`.
- [ ] Post-merge CI на коммите слияния — 7/7.
- [ ] Git tree коммита слияния совпадает с tree проверенного HEAD (`git rev-parse <sha>^{tree}`).
- [ ] С разрешения владельца: аннотированный тег `v0.1.0` на коммите слияния и GitHub Release с текстом
      `docs/release/RELEASE_NOTES_v0.1.0.md`. Образы не публикуются.
- [ ] После выпуска: `docs/TASKS.md` (T-020 → ACCEPTED/DONE по решению ревью), `docs/HANDOFF.md`.

## C. Повторная проверка перед следующим выпуском

1. Пересобрать образы (`--pull`, обновления ОС при сборке) и повторить сканирование Trivy, pip-audit, npm audit;
   обновить SBOM.
2. На свежем стенде: `lab/scripts/lab-check.sh` (первым, F-5), затем `hardening_check.py check lab`,
   `release-e2e-check.sh`, `security-probe.sh`, `offline-check.sh`, `compose-persistence-check.sh`,
   `.github/scripts/perf/measure-reports.sh profile`; Playwright `@smoke`/`@lab`.
4. Сверить версии nginx с https://nginx.org/en/security_advisories.html (не по результатам Trivy).
5. Сверить `KNOWN_LIMITATIONS.md` и `INVENTORY.md`.
