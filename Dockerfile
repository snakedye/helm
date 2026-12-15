FROM rust:1.93-bookworm AS rust-base

WORKDIR /usr/src/helm

FROM rust-base AS experiment-build

COPY Cargo.toml Cargo.lock ./
COPY helm-cli/ helm-cli/
COPY helm-core/ helm-core/
COPY helm-db/ helm-db/
COPY helm-experiment/ helm-experiment/
COPY helm-net/ helm-net/
COPY src/ src/

ARG HELM_BUILD_REVISION=unknown
RUN HELM_EXPERIMENT_BUILD_REVISION="$HELM_BUILD_REVISION" \
    HELM_EXPERIMENT_NODE_BIN=/usr/local/bin/helm \
    cargo build --locked --release -p helm -p helm-experiment

FROM debian:bookworm-slim AS experiment

RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=experiment-build /usr/src/helm/target/release/helm /usr/src/helm/target/release/helm-experiment /usr/local/bin/

WORKDIR /runs
ENTRYPOINT ["/usr/local/bin/helm-experiment"]

FROM rust-base AS node

COPY . .
RUN cp .env.template .env
RUN cargo build -p helm --release && mv target/release/helm /usr/local/bin/

RUN mkdir -p /home/helm
EXPOSE 3333 9000

ENV HELM_API_PORT=3333
ENV HELM_P2P_PORT=9000
ENV HELM_BLOCK_FILE=/home/helm/blocks.dat
ENV HELM_INDEX_DB_PATH=/home/helm/index.db

ENTRYPOINT ["helm"]
