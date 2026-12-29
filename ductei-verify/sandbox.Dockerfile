# Image for the [container] section of verify.toml: Rust, clippy and this repo's dependencies,
# fetched now because the gates run with no network. Build it from a checkout you trust
# (never from a candidate worktree), and again whenever Cargo.lock changes:
#
#   docker build -f ductei-verify/sandbox.Dockerfile -t ductei-verify-sandbox .
#
# The base needs sh, tar, timeout and a C linker, plus git for this repo's own tests.
# `cargo fetch` needs every git dependency to be reachable without a login.
# A candidate that adds a dependency fails until you rebuild. Pin BASE by digest for repeatable builds.
ARG BASE=rust:1.97
FROM ${BASE}
RUN cargo clippy --version || rustup component add clippy
# The source is only mounted for this step, so no copy of it stays in the image.
RUN --mount=type=bind,target=/src cd /src && cargo fetch --locked
