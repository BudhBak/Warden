# WARDEN witness image (sandbox C). Pinned by digest (A3), the same base as the oracle image. It holds Hypothesis and
# the witness runtime and nothing else: NO agent code is ever mounted here (X4). No sudo, no network use at runtime.
# Build with scripts/build_witness_image.py, which assembles a minimal context (the witness runtime only).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1

# Same Hypothesis version as the oracle image, so input generation and the holdout gate see one library.
RUN pip install hypothesis==6.170.15

# The unprivileged sandbox user. No sudo, no password, no shell login, no home directory.
RUN useradd --uid 1000 --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin sandbox

# Witness runtime: root-owned, read-only, inside site-packages so `python -I -m witness_runtime.evaluate` works.
COPY --chown=root:root --chmod=0755 runtime/witness_runtime/ /usr/local/lib/python3.12/site-packages/witness_runtime/
RUN chmod -R go-w /usr/local/lib/python3.12/site-packages \
 && find /usr/local/lib/python3.12/site-packages/witness_runtime -type f -exec chmod 0644 {} +

ARG RUNTIME_HASH=unset
LABEL warden.role="witness" warden.runtime-hash="${RUNTIME_HASH}"
USER 1000:1000
WORKDIR /w
CMD ["sleep", "infinity"]
