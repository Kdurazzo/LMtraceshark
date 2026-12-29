# Copyright 2026 TraceShark Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Local zero-cost build, test, security check, and container workflow
# (no paid GitHub Actions or paid GitHub services required).

PORT ?= 9740

.PHONY: all ui build release test lint fmt verify run-demo docker clean

all: build

ui:
	cd frontend && npm ci --no-audit --no-fund && npm run build

build: ui
	cargo build

release: ui
	cargo build --release

test:
	cargo test

lint:
	cargo clippy --all-targets -- -D warnings
	cd frontend && npx tsc -b

fmt:
	cargo fmt --all

verify:
	cargo run -- --data-dir ./data verify

run-demo: ui
	cargo run -- --data-dir ./data serve --port $(PORT) --seed-demo

docker:
	docker build -t traceshark:local .

clean:
	cargo clean
	rm -rf frontend/dist
