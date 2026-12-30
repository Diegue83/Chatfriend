# Imagen del servidor de mensajería para Render (o cualquier host Docker).
# Build en dos etapas: compila con Rust y deja una imagen final pequeña.

FROM rust:1-slim-bookworm AS build
WORKDIR /build

# Dependencias de sistema para compilar (rusqlite va con SQLite incluido,
# "bundled", así que no hace falta libsqlite3 del sistema).
RUN apt-get update && apt-get install -y --no-install-recommends \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Primero solo los manifiestos, para cachear dependencias entre builds.
COPY Cargo.toml Cargo.lock* ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release \
    && rm -rf src

# Ahora sí, el código real.
COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM debian:bookworm-slim
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /app mensajeria \
    && mkdir -p /app/uploads \
    && chown -R mensajeria:mensajeria /app

COPY --from=build /build/target/release/servidor-mensajeria /app/servidor-mensajeria

USER mensajeria

# Render inyecta PORT; el servidor lo lee de la variable de entorno.
# 8080 es solo el valor por defecto para correrlo local con Docker.
ENV PORT=8080 \
    DATABASE_PATH=/app/mensajeria.db \
    UPLOADS_DIR=/app/uploads
EXPOSE 8080

CMD ["/app/servidor-mensajeria"]
