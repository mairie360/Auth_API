# Images are pinned by digest (Renovate bumps tag and digest together): a re-pushed tag cannot
# change what gets built. Same toolchain as API_template (MAIR-427). Builder, runtime and
# development.Dockerfile share one Debian release (13 "trixie"), so the binary links against the
# glibc and OpenSSL the runtime image ships (MAIR-741: Debian 12's distroless libssl3 is unpatched).
FROM rust:1.100-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/app

# --- Dependency cache: rebuilt only when Cargo.toml or Cargo.lock change ---
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo "fn main() {}" > src/main.rs \
    && touch src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY . .
# `--locked`: build exactly the reviewed `Cargo.lock`, fail instead of resolving new versions.
# `touch`: the placeholder sources above are newer than the real ones' checkout time.
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked

# --- Stage 2: runtime (distroless, non-root) ---
# `:nonroot` runs as uid/gid 65532. The binary stays owned by root and is only readable and
# executable by that user: the API never writes to the filesystem (configuration comes from
# environment variables, state lives in Postgres and Redis), so a read-only root filesystem works.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:532c7a94f9e96ba9db75eb9388f4227751131c7cb0a411d1a8521af4096135de
WORKDIR /app

COPY --from=builder --chown=0:0 --chmod=0555 /usr/src/app/target/release/auth_api /app/auth-api

# Numeric uid/gid, so Kubernetes `runAsNonRoot: true` can verify it without resolving a name.
USER 65532:65532

CMD ["/app/auth-api"]
