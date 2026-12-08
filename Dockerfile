FROM python:3.12-slim

# Run as non-root user for least-privilege VPC/container security
RUN useradd --create-home --shell /bin/sh anima
WORKDIR /app

COPY anima.py anima_sidecar.py ./
COPY sample_data ./sample_data

RUN mkdir -p /app/.anima && chown -R anima:anima /app
USER anima

ENV ANIMA_HOST=0.0.0.0
ENV ANIMA_PORT=8088
ENV ANIMA_DB=/app/.anima/memory.db
ENV ANIMA_RULES=/app/sample_data/rules.json
ENV ANIMA_CONCEPTS=/app/sample_data/concepts.json

EXPOSE 8088
CMD ["python3", "anima_sidecar.py"]
