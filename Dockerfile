# syntax=docker/dockerfile:1
FROM python:3.13-slim AS build
WORKDIR /src
RUN pip install --no-cache-dir --upgrade pip build
COPY pyproject.toml README.md ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

FROM python:3.13-slim
ARG TB_BUILD_COMMIT=""
LABEL org.opencontainers.image.title="teufelsberg" \
      org.opencontainers.image.description="Self-hosted security operations layer"
# the data directory is the default, /var/lib/teufelsberg: no variable, so a SEETACT_ or
# TEUFELSBERG_DATA_DIR set by the user never conflicts with one set by the image (ADR 0042)
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    TB_BUILD_COMMIT=${TB_BUILD_COMMIT}
# sqv (Sequoia, GPL-2.0-or-later) verifies CSAF signatures as a separate process:
# ADR 0036, THIRD-PARTY-NOTICES.md.
RUN apt-get update \
 && apt-get install -y --no-install-recommends sqv \
 && rm -rf /var/lib/apt/lists/*
COPY LICENSE THIRD-PARTY-NOTICES.md /usr/share/doc/teufelsberg/
COPY --from=build /dist/*.whl /tmp/
# [ml]: the runtime of the local helper model (ADR 0064); the model itself is downloaded
# only when a person turns it on
RUN pip install --no-cache-dir "$(echo /tmp/*.whl)[ml]" && rm /tmp/*.whl \
 && useradd --system --uid 10001 --home-dir /var/lib/teufelsberg --shell /usr/sbin/nologin teufelsberg \
 && mkdir -p /var/lib/teufelsberg /var/lib/seetact-sentinel /var/lib/seetact-watcher \
 && chown teufelsberg:teufelsberg /var/lib/teufelsberg /var/lib/seetact-sentinel /var/lib/seetact-watcher
USER 10001
VOLUME ["/var/lib/teufelsberg"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD ["python", "-m", "teufelsberg.healthcheck"]
ENTRYPOINT ["teufelsberg"]
CMD ["serve"]
