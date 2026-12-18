FROM rust:1.99-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --locked -p halopsa-mcp

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --system --uid 10001 halo
COPY --from=builder /app/target/release/halopsa-mcp /usr/local/bin/
USER 10001
ENTRYPOINT ["halopsa-mcp"]
