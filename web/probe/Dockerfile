# Синтетический зонд проверки областей оценки (T-024): временные контейнеры area-check («приманка», контроль метода,
# сетевое пространство web-zap — T-028). Собирает area-check.sh build.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10020 --no-create-home --shell /usr/sbin/nologin probe
COPY probe.py /opt/nt-probe/probe.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10020
CMD ["python3", "/opt/nt-probe/probe.py", "idle"]
