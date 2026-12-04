# NULLTRACE frontend — образ каркаса T-009.
# Сборка строго по package-lock.json; раздача через nginx от непривилегированного пользователя.
FROM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# T-020 (ревью PR #13 J2): официальный образ nginx стабильной ветки с исправлениями всех опубликованных
# advisories (1.30.8). nginxinc/nginx-unprivileged с 1.30.7+ не выпущен; непривилегированный режим
# воспроизведён явно: основная конфигурация nginx-main.conf (без `user`, pid и временные каталоги в /tmp)
# и USER 101 (пользователь nginx образа). Порт 8080 задаёт nginx.conf.
FROM nginx:1.30.8-alpine@sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3 AS runtime
# T-020 (D-024): обновления безопасности ОС поверх закреплённой базы (docs/release/SUPPLY_CHAIN.md).
RUN apk upgrade --no-cache
COPY nginx-main.conf /etc/nginx/nginx.conf
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
USER 101
EXPOSE 8080
