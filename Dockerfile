FROM golang:1.26-bookworm AS source
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/policy/ internal/policy/

FROM source AS gateway-build
COPY internal/requestprofile/ internal/requestprofile/
COPY gateway/ gateway/
RUN CGO_ENABLED=0 go run -mod=readonly ./gateway/cmd/wirebuild /caddy

FROM source AS control-build
COPY internal/ internal/
COPY cmd/turing-wall/ cmd/turing-wall/
RUN CGO_ENABLED=1 go build -mod=readonly -trimpath -o /turing-wall ./cmd/turing-wall

FROM debian:bookworm-slim AS base
COPY --from=source /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
ENV LOG_DIR=/logs
RUN mkdir /logs && chown 10001:10001 /logs

FROM base AS edge
COPY --from=gateway-build /caddy /usr/bin/caddy
COPY --chown=10001:10001 gateway/Caddyfile /etc/caddy/Caddyfile
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
RUN mkdir /data /config && chown 10001:10001 /data /config
USER 10001:10001
CMD ["caddy","run","--config","/etc/caddy/Caddyfile"]

FROM base AS control
COPY --from=control-build /turing-wall /usr/bin/turing-wall
RUN mkdir /state && chown 10001:10001 /state
ENV STATE_DB=/state/control.sqlite CONTROL_LISTEN=0.0.0.0:8180
USER 10001:10001
CMD ["turing-wall"]
