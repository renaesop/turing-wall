FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY gateway/go.mod gateway/go.sum ./
RUN go mod download
COPY gateway/ .
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -o /caddy ./cmd/caddy

FROM debian:bookworm-slim AS edge
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /caddy /usr/bin/caddy
COPY --chown=10001:10001 gateway/Caddyfile /etc/caddy/Caddyfile
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config LOG_DIR=/logs
RUN mkdir /data /config /logs && chown -R 10001:10001 /data /config /logs
USER 10001:10001
CMD ["caddy","run","--config","/etc/caddy/Caddyfile"]

FROM python:3.12-slim-bookworm AS control
COPY --from=ghcr.io/astral-sh/uv:0.13.9 /uv /usr/local/bin/
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev && mkdir /state /logs && chown 10001:10001 /state /logs
COPY --chown=10001:10001 turing_wall ./turing_wall
USER 10001:10001
ENV LOG_DIR=/logs STATE_DB=/state/control.sqlite PYTHONDONTWRITEBYTECODE=1
CMD [".venv/bin/uvicorn","turing_wall.web:create_app","--factory","--host","0.0.0.0","--port","8180"]
