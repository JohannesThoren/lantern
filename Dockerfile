# ---- Build: static musl binary ----
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src

# Cache dependencies in their own layer.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release \
    && rm -rf src

COPY src ./src
COPY static ./static
RUN touch src/main.rs && cargo build --release

# ---- Runtime: Alpine + one binary ----
FROM alpine:3
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later"
RUN addgroup -S -g 10001 lantern \
    && adduser -S -D -H -u 10001 -G lantern lantern \
    && mkdir /data && chown lantern:lantern /data
COPY --from=build /src/target/release/lantern /usr/local/bin/lantern

USER lantern
ENV LANTERN_DATA=/data \
    LANTERN_ADDR=0.0.0.0:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["lantern", "healthcheck"]
ENTRYPOINT ["lantern"]
