# WARDEN oracle image (sandboxes B, B0, S). Pinned by digest (A3). No credentials, no sudo, no network use at runtime.
# Build with scripts/build_oracle_image.py, which assembles a minimal context (the WARDEN runtime only).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1

# pytest >= 8.4 for --disable-plugin-autoload. Every version below is >= 2 weeks old at the 2026-12-01 build.
RUN pip install \
      pytest==9.1.1 \
      hypothesis==6.170.15 \
      coverage==7.17.3

# The unprivileged sandbox user. No sudo, no password, no shell login, no home directory.
RUN useradd --uid 1000 --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin sandbox

# WARDEN runtime: root-owned, read-only, inside site-packages so `python -I` can import it.
COPY --chown=root:root --chmod=0644 runtime/warden_boot.py runtime/warden_guard.py /usr/local/lib/python3.12/site-packages/
COPY --chown=root:root --chmod=0755 runtime/oracle_fixtures/ /usr/local/lib/python3.12/site-packages/oracle_fixtures/

RUN mkdir -p /opt/warden && chmod 0755 /opt/warden
COPY --chown=root:root --chmod=0644 versions.py /opt/warden/versions.py
RUN python /opt/warden/versions.py > /opt/warden/versions.json && rm /opt/warden/versions.py \
 && chmod -R go-w /usr/local/lib/python3.12/site-packages /opt/warden \
 && find /usr/local/lib/python3.12/site-packages/oracle_fixtures -type d -exec chmod 0755 {} + \
 && find /usr/local/lib/python3.12/site-packages/oracle_fixtures -type f -exec chmod 0644 {} +

ARG RUNTIME_HASH=unset
LABEL warden.role="oracle" warden.runtime-hash="${RUNTIME_HASH}"
USER 1000:1000
WORKDIR /w
CMD ["sleep", "infinity"]
