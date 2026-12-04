# NULLTRACE lab-runner — исполнитель учебных сценариев (только стандартная библиотека Python).
# Сеть: только lab (internal). Обмен с backend — Unix-сокет в общем volume (D-018).
FROM ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 AS uv

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
# T-020 (D-024): обновления безопасности ОС поверх закреплённой базы — исправления, вышедшие после
# публикации базового образа (результаты сканирования — docs/release/SUPPLY_CHAIN.md).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
# uid 10002, общая с backend группа сокета gid 10010. Каталог сокета: setgid, 2770.
RUN groupadd --system --gid 10010 labsock \
 && useradd --system --uid 10002 --gid 10010 --no-create-home --shell /usr/sbin/nologin labrunner \
 && install -d -m 2770 -o 10002 -g 10010 /run/nulltrace-lab
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10002:10010
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=5 \
  CMD ["python", "-c", "import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(2); s.connect('/run/nulltrace-lab/runner.sock'); s.sendall(b'{\"v\":1,\"op\":\"ping\"}\\n'); sys.exit(0 if b'\"ok\":true' in s.recv(4096) else 1)"]
CMD ["nulltrace-lab-runner"]
