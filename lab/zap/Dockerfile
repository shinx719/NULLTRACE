# NULLTRACE ZAP — производный минимизированный образ пассивного анализа (T-015, D-019).
#
# База — официальный образ OWASP ZAP по закреплённому digest (ZAP 2.17.1, Temurin 17.0.21.1, пользователь
# zap uid 1000). Удаляются все дополнения, кроме необходимых для пассивного анализа; набор оставшихся файлов
# сверяется со списком `addons.txt` — сборка падает при любом расхождении (воспроизводимость).
# Дополнения при запуске не загружаются и не обновляются (-silent, без -addonupdate).
FROM ghcr.io/zaproxy/zaproxy@sha256:e9421ba95e28b0a901738be36ef3bc5697844185b839e1ae12ff1089a85821bc

USER root
# T-020 (D-024): обновления безопасности ОС поверх закреплённой базы (docs/release/SUPPLY_CHAIN.md).
RUN apk upgrade --no-cache
COPY addons.txt /zap/nulltrace/addons.txt
COPY log4j2.properties /zap/nulltrace/log4j2.properties
COPY start-zap.sh /zap/nulltrace/start-zap.sh
# Оставляем только файлы из addons.txt; всё остальное в /zap/plugin удаляется.
RUN set -eu; cd /zap/plugin; \
    for f in *; do grep -qxF "$f" /zap/nulltrace/addons.txt || rm -f -- "$f"; done; \
    ls -1 /zap/plugin | sort > /tmp/actual; sort /zap/nulltrace/addons.txt > /tmp/expected; \
    diff -u /tmp/expected /tmp/actual; rm -f /tmp/actual /tmp/expected; \
    chmod 0444 /zap/nulltrace/addons.txt /zap/nulltrace/log4j2.properties; \
    chmod 0555 /zap/nulltrace/start-zap.sh
USER zap
ENTRYPOINT ["/zap/nulltrace/start-zap.sh"]
