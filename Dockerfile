# syntax=docker/dockerfile:1
# OpsPilot control plane: the server with its dashboard, plus the CLI. Multi-stage; the runtime image has no shell
# and runs as a non-root user. Agents are not containers: they run on the managed servers (packaging/).

FROM node:26-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm AS rust
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p opspilot-server -p opspilot-cli \
 && mkdir -p /out/data \
 && cp target/release/opspilot-server target/release/opspilot /out/

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=rust /out/opspilot-server /out/opspilot /usr/local/bin/
COPY --from=web /src/web/dist /usr/share/opspilot/web
COPY --from=rust --chown=nonroot:nonroot /out/data /data
# The server refuses plain HTTP on a non-loopback address: set OPSPILOT_BEHIND_PROXY=true and
# OPSPILOT_PUBLIC_URL=https://… (see compose.yaml), or mount a certificate and set OPSPILOT_TLS_CERT/KEY.
ENV OPSPILOT_BIND=0.0.0.0:8080 \
    OPSPILOT_DATA_DIR=/data \
    OPSPILOT_WEB_DIR=/usr/share/opspilot/web
USER nonroot
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/opspilot-server", "health"]
ENTRYPOINT ["/usr/local/bin/opspilot-server"]
CMD ["serve"]
