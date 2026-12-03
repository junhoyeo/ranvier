# Convenience targets. Every target is also documented in the README.

PYTHON ?= python3

.PHONY: test test-python test-rust worker move parity benchmark clean

test: test-python test-rust

test-python:
	cd python && $(PYTHON) -m pytest

test-rust:
	cargo test --workspace

worker:
	cargo build --release --bin ranvier-worker

move:
	cd move && aptos move test

parity:
	cargo build --locked -p ranvier-node --bin ranvier-node
	$(PYTHON) tools/generate_parity_fixture.py --node "$${CARGO_TARGET_DIR:-target}/debug/ranvier-node"
	cargo test --locked -p ranvier-core --test parity

benchmark:
	cd python && $(PYTHON) -m ranvier.benchmark --rounds 3 --size 16 --output benchmark

clean:
	cargo clean
	rm -rf python/.pytest_cache python/build python/dist benchmark
