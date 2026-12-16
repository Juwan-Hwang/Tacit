# Build from the repository root:
#   docker build -f crates/tacit-relay/Dockerfile -t tacit-relay .
# Run (certificate, key and secret live in a volume):
#   docker run --rm -v tacit-relay:/data tacit-relay init --cert /data/relay-cert.der --key /data/relay-key.der
#   docker run -d -p 4433:4433/udp -v tacit-relay:/data \
#     -e TACIT_RELAY_SECRET_FILE=/data/secret.hex tacit-relay
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p tacit-relay

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /data relay \
    && mkdir -p /data && chown relay /data
COPY --from=build /src/target/release/tacit-relay /usr/local/bin/tacit-relay
USER relay
WORKDIR /data
ENV TACIT_RELAY_LISTEN=0.0.0.0:4433 \
    TACIT_RELAY_CERT=/data/relay-cert.der \
    TACIT_RELAY_KEY=/data/relay-key.der
EXPOSE 4433/udp
ENTRYPOINT ["tacit-relay"]
