FROM rust:1.97-bookworm AS build
WORKDIR /usr/src/helm
COPY . .
RUN cargo build --locked --release -p helm

FROM debian:bookworm-slim
RUN groupadd --gid 10001 helm && useradd --uid 10001 --gid helm --create-home helm
COPY --from=build /usr/src/helm/target/release/helm /usr/local/bin/helm
USER helm
ENV HELM_API_PORT=3333 \
    HELM_P2P_PORT=9000 \
    HELM_BLOCK_FILE=/home/helm/v0.3-blocks.dat \
    HELM_INDEX_DB_PATH=/home/helm/v0.3-index.db
EXPOSE 3333 9000
ENTRYPOINT ["helm"]
