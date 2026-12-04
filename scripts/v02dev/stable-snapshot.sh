#!/usr/bin/env bash
# Снимок ресурсов стабильной версии v0.1.0 (T-024, REQ-117) — только чтение.
#   sudo bash scripts/v02dev/stable-snapshot.sh КАТАЛОГ_CHECKOUT_v0.1.0 > снимок.txt
# Сравнение до и после работ: diff снимков (строки с отметками времени снимка не выводятся).
#
# Фиксируется: идентификаторы образов nulltrace-*:dev (и прочих тегов nulltrace-*), volume проекта nulltrace
# (метаданные и SHA-256 файлов внутри — чтение через одноразовый контейнер без сети, том только для чтения),
# сети проекта, контейнеры проекта (образ, время старта), SHA-256 файлов секретов и резервных копий в checkout v0.1.0.
# Том читается от uid владельца файлов backend (10001) без capabilities.
# Значения секретов и содержимое БД не выводятся — только хэши и имена файлов. Ничего не создаётся и не удаляется,
# кроме одноразового контейнера чтения (--rm).
set -euo pipefail
STABLE="${1:?укажите каталог checkout v0.1.0}"
PROJECT="${STABLE_PROJECT:-nulltrace}"

echo "## images"
docker images --no-trunc --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep -E '^nulltrace-' | grep -v ':v02dev ' | sort

echo "## volumes"
for v in $(docker volume ls -q --filter "label=com.docker.compose.project=${PROJECT}" | sort); do
  echo "volume ${v} created=$(docker volume inspect -f '{{.CreatedAt}}' "${v}")"
done

echo "## volume-data"
img="$(docker images -q "nulltrace-backend:dev" | head -n1)"
if [ -n "${img}" ] && docker volume inspect "${PROJECT}_data" >/dev/null 2>&1; then
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --user 10001 -v "${PROJECT}_data:/snap:ro" --entrypoint sh "${img}" \
    -c 'cd /snap && find . -type f ! -name "*.controller.lock" -print0 | sort -z | xargs -0 -r sha256sum'
  # Файл блокировки управляющего процесса (PID) переписывается при каждом старте backend — не данные.
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --user 10001 -v "${PROJECT}_data:/snap:ro" --entrypoint sh "${img}" -c 'ls -1 /snap'
fi

echo "## networks"
docker network ls --no-trunc --filter "label=com.docker.compose.project=${PROJECT}" --format '{{.Name}} {{.ID}}' | sort

echo "## containers"
docker ps -a --no-trunc --filter "label=com.docker.compose.project=${PROJECT}" \
  --format '{{.Names}} {{.ID}} {{.Image}}' | sort | while read -r name id image; do
  echo "${name} ${id} ${image} $(docker inspect -f 'image_id={{.Image}} started_at={{.State.StartedAt}} status={{.State.Status}} restarts={{.RestartCount}}' "${id}")"
done

echo "## secrets"
if [ -d "${STABLE}/lab/.secrets" ]; then
  (cd "${STABLE}/lab/.secrets" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum)
fi

echo "## backups"
if [ -d "${STABLE}/backups" ]; then
  (cd "${STABLE}/backups" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum)
fi

echo "## tag"
git -c safe.directory='*' -C "${STABLE}" rev-parse 'v0.1.0^{}' 'v0.1.0'
