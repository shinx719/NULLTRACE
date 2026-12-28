# NULLTRACE web-executor (T-027): сервер протокола сокета v2. Только стандартная библиотека Python.
# Контекст сборки — каталог web/ (нужен web/core); список файлов контекста — Dockerfile.dockerignore
# (каталоги секретов и подтверждений областей в контекст не попадают).
# Сети области: zap-net и ctl-net (internal, isolated), вне stand-net (T-028 §28.7.1). Обмен с backend — Unix-сокет
# в volume web-socket.
FROM ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 AS uv

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
COPY core/pyproject.toml core/README.md /src/core/
COPY core/src /src/core/src
WORKDIR /src/executor
COPY executor/pyproject.toml executor/uv.lock executor/README.md ./
COPY executor/src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
# Обновления безопасности ОС поверх закреплённой базы (как lab-runner, D-024).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
# uid 10021, группа сокета gid 10020 (контракт v2 §1; общая только с backend). Каталог сокета: 2770.
RUN groupadd --system --gid 10020 websock \
 && useradd --system --uid 10021 --gid 10020 --no-create-home --shell /usr/sbin/nologin webexec \
 && install -d -m 2770 -o 10021 -g 10020 /run/nulltrace-web
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10021:10020
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=5 \
  CMD ["python", "-c", "import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(2); s.connect('/run/nulltrace-web/executor.sock'); s.sendall(b'{\"v\":2,\"op\":\"ping\"}\\n'); sys.exit(0 if b'\"ok\":true' in s.recv(16384) else 1)"]
CMD ["nulltrace-web-executor"]
