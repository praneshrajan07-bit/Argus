# syntax=docker/dockerfile:1
# =============================================================================
# argus-verify v3.0 (Wire SemVer 1.1.0) — Hardened Multi-Stage FastAPI Sidecar
# Digest-pinned node:24-slim (Stage 0 Workbench SPA) + python:3.12-slim
# (Stages 1 & 2), lockfile-constrained runtime, non-root uid 1000:1000,
# --read-only rootfs compatible (HOME=/tmp, TMPDIR=/tmp), fail-closed non-loopback
# showcase default, loopback-default proxy header trust.
# =============================================================================

# Stage 0: Verified multi-arch OCI Image Index digest (linux/amd64, linux/arm64)
# Can be substituted in CI via `--build-context web-builder=/tmp/prebuilt_web_ctx`.
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS web-builder

WORKDIR /web

COPY web/package.json web/package-lock.json ./
RUN npm ci --no-fund
COPY web ./
RUN npm run typecheck && npm run verify:webcrypto && npm run build && mv dist /web_dist

# Stage 1: Verified multi-arch OCI Image Index digest (linux/amd64, linux/arm64, etc.)
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS wheel-builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SOURCE_DATE_EPOCH=1795996800

WORKDIR /src

COPY pyproject.toml README.md LICENSE COMMERCIAL-LICENSE.md DESIGN.md ./
COPY argus_verify ./argus_verify
COPY benchmarks ./benchmarks

RUN pip install --no-cache-dir "setuptools>=77.0.3" \
    && pip wheel --no-build-isolation --no-deps --wheel-dir /wheels .

# -----------------------------------------------------------------------------
# Stage 2: Minimal non-root runtime image (read-only rootfs safe)
# -----------------------------------------------------------------------------
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

LABEL org.opencontainers.image.title="argus-verify" \
      org.opencontainers.image.description="Air-gapped, zero-LLM proof-carrying AML verification sidecar (+ Z3 SMT & Dual-Surface Glass Proof Inspector)" \
      org.opencontainers.image.source="https://github.com/praneshrajan07-bit/Argus" \
      org.opencontainers.image.url="https://github.com/praneshrajan07-bit/Argus" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="1.1.0" \
      org.opencontainers.image.vendor="praneshrajan07-bit"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp \
    TMPDIR=/tmp \
    PORT=8000 \
    ARGUS_BIND_HOST=0.0.0.0 \
    ARGUS_PUBLIC_READONLY_SHOWCASE=1 \
    ARGUS_WEB_DIST_DIR=/app/web_dist \
    ARGUS_FORWARDED_ALLOW_IPS=127.0.0.1 \
    ARGUS_ALLOW_SIMULATED_CLOCK=0 \
    ARGUS_ALLOW_PRIVATE_LLM_NETWORK=0 \
    ARGUS_ALLOW_RAW_PRIVATE_KEY_OVER_HTTP=0 \
    ARGUS_MAX_DAILY_LLM_SPEND_USD=5.00 \
    ARGUS_LOAD_DOTENV=0

# Runtime shared libraries required by z3-solver (libz3.so -> libgomp1, libstdc++6).
# Zero curl/wget in runtime image; HEALTHCHECK uses pure-stdlib urllib.request.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libgomp1 \
        libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=wheel-builder /wheels /wheels
COPY --from=web-builder /web_dist /app/web_dist
COPY requirements/container-runtime.txt /tmp/container-runtime.txt
COPY LICENSE COMMERCIAL-LICENSE.md DESIGN.md ./

# Install deterministic wheel + lockfile-constrained runtime deps (promoted from attested CI wheel-builder when EXPECTED_WHEEL_SHA256 is set)
ARG EXPECTED_WHEEL_SHA256=""
RUN WHEEL_FILE="$(find /wheels -maxdepth 1 -name 'argus_verify-*.whl' | head -n 1)" \
    && test -n "${WHEEL_FILE}" \
    && if [ -n "${EXPECTED_WHEEL_SHA256}" ]; then \
         ACTUAL_SHA="$(sha256sum "${WHEEL_FILE}" | awk '{print $1}')"; \
         echo "Verifying promoted wheel SHA-256: expected=${EXPECTED_WHEEL_SHA256} actual=${ACTUAL_SHA}"; \
         test "${ACTUAL_SHA}" = "${EXPECTED_WHEEL_SHA256}"; \
       fi \
    && pip install --no-cache-dir --prefer-binary -c /tmp/container-runtime.txt "${WHEEL_FILE}[sidecar,smt]" "cryptography>=46.0.0" "starlette>=0.50.0" "fastapi>=0.128.0" \
    && rm -rf /wheels /tmp/container-runtime.txt

# Build-time sovereignty gate: confirm Z3 QF_LIA, FIPS 204 ML-DSA-65 hybrid crypto, ASGI factory,
# Safeguard SG-01..SG-10 surveillance self-test, UI assets + Workbench SPA SHA-384 SRI + zero CDNs,
# and exclusion of benchmarks.harbor container tasks.
RUN python -c "import importlib.util, re, z3; from pathlib import Path; \
s = z3.Solver(); x = z3.Int('x'); s.add(x > 0, x < 2); assert s.check() == z3.sat; \
assert importlib.util.find_spec('benchmarks.harbor') is None; \
assert importlib.util.find_spec('benchmarks.amlworld_benchmark') is not None; \
from argus_verify.crypto import HybridEd25519MLDSA65Signer, is_mldsa65_available, verify_hybrid_ed25519_mldsa65_signature; \
assert is_mldsa65_available(); \
hs = HybridEd25519MLDSA65Signer.generate(); \
env = hs.sign_digest(b'argus.release.provenance.v1', '0' * 64); \
ok_hyb, err_hyb = verify_hybrid_ed25519_mldsa65_signature(env, b'argus.release.provenance.v1', '0' * 64, ed25519_public_key_pem=hs.ed25519_public_key_pem(), mldsa65_public_key_pem=hs.mldsa65_public_key_pem()); \
assert ok_hyb is True and err_hyb is None, f'FIPS 204 ML-DSA-65 verification failed: {err_hyb}'; \
bad_ok, _ = verify_hybrid_ed25519_mldsa65_signature(env, b'argus.release.provenance.v1', 'f' * 64, ed25519_public_key_pem=hs.ed25519_public_key_pem(), mldsa65_public_key_pem=hs.mldsa65_public_key_pem()); \
assert bad_ok is False, 'FIPS 204 ML-DSA-65 negative tamper check failed to reject forged digest'; \
from argus_verify.canary import run_canary_evaluation; \
from argus_verify.safeguard_monitor import run_safeguard_surveillance_self_test; \
from argus_verify.settlement_anchor import keccak256; \
assert keccak256(b'').hex() == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'; \
c = run_canary_evaluation(); assert c.gate_passed; \
sg = run_safeguard_surveillance_self_test(); assert sg.all_healthy, f'Safeguards unhealthy: {sg.unhealthy_safeguard_ids}'; \
web_idx = Path('/app/web_dist/index.html').read_text(encoding='utf-8'); \
wb_tags = re.findall(r'<(?:script|link)\\b[^>]*/assets/[^>]*>', web_idx); \
assert len(wb_tags) >= 2 and all('integrity=\"sha384-' in t for t in wb_tags), f'Workbench SRI missing: {wb_tags}'; \
assert not any(cdn in web_idx for cdn in ('cdn.jsdelivr.net', 'fonts.googleapis.com', 'unpkg.com', 'cdnjs.cloudflare.com')); \
from argus_verify.server import create_sidecar_app; \
from argus_verify.ui import compute_sri_sha384, load_inspector_asset_text; \
css = load_inspector_asset_text('inspector.css'); js = load_inspector_asset_text('inspector.js'); \
assert compute_sri_sha384(css).startswith('sha384-'); \
assert compute_sri_sha384(js).startswith('sha384-'); \
app = create_sidecar_app(); \
print(f'ARGUS_SIDECAR_READY version={app.version} z3={z3.get_version_string()} fips204=ML-DSA-65 canary={c.total_cases}/{c.total_cases} safeguards=10/10 wb_sri={len(wb_tags)}')"

# Drop privileges to unprivileged non-root uid/gid 1000:1000
RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app

# Stamp immutable git commit SHA late in Dockerfile so heavy wheel/Z3 layers stay cached across commits
ARG ARGUS_BUILD_SHA=local
ENV ARGUS_BUILD_SHA=${ARGUS_BUILD_SHA}

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; r = urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/health', timeout=4); assert r.status == 200"

# Single Uvicorn worker fits comfortably inside Azure Container Apps Always Free 0.25 vCPU / 0.5 GiB
# with bounded keep-alive, request recycling, suppressed Server banner, and loopback-default proxy trust.
CMD ["sh", "-c", "exec python -m uvicorn --factory argus_verify.server:create_sidecar_app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --no-server-header --timeout-keep-alive 5 --limit-max-requests 10000 --proxy-headers --forwarded-allow-ips=\"${ARGUS_FORWARDED_ALLOW_IPS:-127.0.0.1}\""]
