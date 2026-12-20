# The base, runtime packages and Python wheel backend are all pinned separately.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS base

FROM base AS builder
WORKDIR /build
COPY packaging/requirements-build.txt ./packaging/
RUN python -m pip install --no-cache-dir --require-hashes -r packaging/requirements-build.txt
COPY pyproject.toml README.md LICENSE COPYRIGHT ./
COPY src ./src
RUN python -m pip wheel --no-index --no-build-isolation --no-deps --wheel-dir /wheels .

FROM base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1 \
    SUVEREN_CACHE=/cache
WORKDIR /app
COPY packaging/requirements.txt ./packaging/
RUN python -m pip install --no-cache-dir --require-hashes -r packaging/requirements.txt
COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir --no-index --no-deps /wheels/*.whl \
    && python -m pip check

# Not root. Reports are written to /work/reports; mount a folder there to keep them.
RUN useradd --create-home --uid 10001 suveren \
    && mkdir -p /work /cache && chown suveren:suveren /work /cache
USER suveren
WORKDIR /work
VOLUME ["/work", "/cache"]
ENTRYPOINT ["suveren"]
CMD ["--help"]
