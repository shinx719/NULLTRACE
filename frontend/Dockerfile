# NULLTRACE frontend — образ каркаса T-009.
# Сборка строго по package-lock.json; раздача через nginx от непривилегированного пользователя.
FROM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6 AS runtime
# T-020 (D-024): обновления безопасности ОС поверх закреплённой базы (результаты сканирования —
# docs/release/SUPPLY_CHAIN.md); затем возврат к непривилегированному пользователю образа (uid 101).
USER root
RUN apk upgrade --no-cache
USER 101
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
