SHELL := /bin/sh
.PHONY: init start test smoke gateway

init:
	@umask 077; if [ ! -f .env ]; then \
	  python3 -c 'from pathlib import Path; import secrets; Path(".env").write_text(Path(".env.example").read_text().replace("ADMIN_TOKEN=", "ADMIN_TOKEN="+secrets.token_urlsafe(36)))'; \
	fi

start: init
	docker compose up -d --build --wait

gateway:
	cd gateway && go build -mod=readonly -o caddy ./cmd/caddy

test:
	uv sync --locked
	uv run ruff check turing_wall tests
	uv run ruff format --check turing_wall tests
	uv run pytest -q
	cd gateway && go test -mod=readonly ./...

smoke: gateway
	gateway/caddy validate --config gateway/Caddyfile
	PYTHONPATH=. uv run python tests/smoke.py gateway/caddy
