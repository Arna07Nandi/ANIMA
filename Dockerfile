FROM python:3.12-slim

# Run as non-root user for least-privilege VPC/container security
RUN useradd --create-home --shell /bin/sh anima
WORKDIR /app

COPY anima.py anima_git.py anima_sidecar.py anima_mcp.py ./
COPY sample_data ./sample_data

RUN mkdir -p /app/.anima && chown -R anima:anima /app
USER anima

ENV ANIMA_HOST=0.0.0.0
ENV ANIMA_PORT=8088
ENV ANIMA_DB=/app/.anima/memory.db
ENV ANIMA_RULES=/app/sample_data/rules.json
ENV ANIMA_CONCEPTS=/app/sample_data/concepts.json
# REQUIRED on non-loopback: pass `-e ANIMA_API_TOKEN="$(openssl rand -hex 24)"` at `docker run`
# The sidecar fails closed and refuses to start if ANIMA_API_TOKEN is missing or < 32 chars.

EXPOSE 8088
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8088/health', timeout=2)" || exit 1

CMD ["python3", "anima_sidecar.py"]
