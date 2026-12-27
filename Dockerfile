# Images are pinned by digest (Renovate bumps tag and digest together): a re-pushed tag cannot
# change what gets built. Same toolchain as API_template (MAIR-427). Builder, runtime and
# development.Dockerfile share one Debian release (13 "trixie"), so the binary links against the
# glibc and OpenSSL the runtime image ships (MAIR-741: Debian 12's distroless libssl3 is unpatched).
FROM rust:1.100-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/app

# --- Dependency cache: rebuilt only when Cargo.toml or Cargo.lock change ---
# MAIR-1490: when `Cargo.lock` changes, this layer is built again, but from the `target/` of the
# previous build, kept in the BuildKit cache mount `/cargo-target-cache` (restored by mairie360/CICD
# `docker-release` on the CI runner): only the crates whose version changed are compiled again. The
# mount is not part of the layer, so `target/` is copied in from it, built in place (same path, so
# cargo's fingerprints still match) and copied back. The layer still holds the whole `target/`, as
# before: a code change alone reuses it without touching the mount. An empty mount (a builder that
# never built this image) builds every dependency, as before. Above 4 GiB (stale versions add up
# from one bump to the next) the mount is emptied, so the cache saved by the CI stays small.
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,id=auth-api-target,target=/cargo-target-cache,sharing=locked \
    mkdir -p src \
    && echo "fn main() {}" > src/main.rs \
    && touch src/lib.rs \
    && mkdir -p target && cp -a /cargo-target-cache/. target/ \
    && cargo build --release --locked \
    && rm -rf src \
    && find /cargo-target-cache -mindepth 1 -delete \
    && if [ "$(du -sm target | cut -f1)" -le 4096 ]; then cp -a target/. /cargo-target-cache/; fi

COPY . .
# `--locked`: build exactly the reviewed `Cargo.lock`, fail instead of resolving new versions.
# `touch`: the placeholder sources above are newer than the real ones' checkout time.
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked

# --- Stage 2: runtime (distroless, non-root) ---
# `:nonroot` runs as uid/gid 65532. The binary stays owned by root and is only readable and
# executable by that user: the API never writes to the filesystem (configuration comes from
# environment variables, state lives in Postgres and Redis), so a read-only root filesystem works.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
WORKDIR /app

COPY --from=builder --chown=0:0 --chmod=0555 /usr/src/app/target/release/auth_api /app/auth-api

# Numeric uid/gid, so Kubernetes `runAsNonRoot: true` can verify it without resolving a name.
USER 65532:65532

CMD ["/app/auth-api"]
