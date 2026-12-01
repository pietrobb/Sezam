# Images pinned by digest (INV-10, review 8bc70f7 M9); Dependabot moves tag and digest together.

# The team log's rules are the Rust core's (docs/CORE_UNIFICATION.md): its
# Python binding, built from the sources and lock files in this repository.
FROM rust:1.100.0@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS core
WORKDIR /src
COPY core /src/core
RUN cargo build --release --locked --manifest-path core/py/Cargo.toml \
    && cp core/py/target/release/libsezam_sync_core.so /sezam_sync_core.abi3.so

FROM python:3.11.18-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --system sezam \
    && useradd --system --gid sezam --home-dir /app sezam \
    && mkdir -p /app/data \
    && chown sezam:sezam /app/data

COPY server/requirements.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt

COPY --from=core /sezam_sync_core.abi3.so /usr/local/lib/python3.11/site-packages/sezam_sync_core.abi3.so
COPY --chown=sezam:sezam server /app/server
# The desktop's door to the core's team log, shared with the server.
COPY --chown=sezam:sezam src/sezam/teamlog.py /app/server/app/teamlog_core.py
# So are the key voucher lists of retired identity keys (goal #443).
COPY --chown=sezam:sezam src/sezam/key_vouchers.py /app/server/app/key_vouchers_core.py
COPY --chown=sezam:sezam web /app/web

USER sezam

EXPOSE 8000

# Client IPs (PIN rate limit, audit) come from X-Forwarded-For, but only when
# the TCP peer is in FORWARDED_ALLOW_IPS (the host reverse proxy); others
# cannot spoof it. Without this every client looks like the proxy.
ENV FORWARDED_ALLOW_IPS=127.0.0.1

CMD ["python", "-m", "uvicorn", "server.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4", "--proxy-headers"]
