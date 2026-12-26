SHELL := /bin/sh
.PHONY: nginx-bouncer nginx-smoke init start test smoke gateway control compose-check

init:
	CGO_ENABLED=0 go run -mod=readonly ./cmd/init

start: init
	docker compose up -d --build --wait

gateway:
	CGO_ENABLED=0 go run -mod=readonly ./gateway/cmd/wirebuild gateway/caddy

nginx-bouncer:
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o bin/nginx-bouncer ./cmd/nginx-bouncer

nginx-smoke: nginx-bouncer
	CGO_ENABLED=1 go test -mod=readonly -tags=integration -count=1 -v ./integration -run '^TestNGINX$$'

control:
	CGO_ENABLED=1 go build -mod=readonly -trimpath -o bin/turing-wall ./cmd/turing-wall

test:
	CGO_ENABLED=0 go test -mod=readonly ./gateway/... ./cmd/nginx-bouncer ./internal/bouncer ./cmd/init ./cmd/prepare-benchmarks ./cmd/train-profile ./cmd/waf-benchmark ./internal/requestprofile ./internal/policy
	CGO_ENABLED=1 go test -mod=readonly ./cmd/turing-wall ./internal/logs ./internal/control

smoke: gateway
	gateway/caddy validate --config gateway/Caddyfile
	CGO_ENABLED=1 go test -mod=readonly -tags=integration -count=1 -v ./integration -run '^TestTLS$$'

compose-check:
	CGO_ENABLED=1 go test -mod=readonly -tags=integration -count=1 -v ./integration -run '^TestCompose$$'
