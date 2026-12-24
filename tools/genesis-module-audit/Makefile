# SPDX-License-Identifier: AGPL-3.0-or-later
# Standalone production-feature module audit. Needs the generated inputs
# .v3-guest/aptos-vm at the repository root (see tools/v3-integration-native).
#
#   make run PARENT=/abs/parent.bcs BUNDLE=/abs/bundle.bcs [PROFILE=/abs/profile.bcs]
CARGO ?= cargo
BUILD_PROFILE ?= dev
PROFILE ?= $(CURDIR)/../../proofs/general-move-v3/profile/profile.bcs
REPORT ?= $(CURDIR)/report.json

.PHONY: lock graph test run abi

# `cargo metadata` would also need the crates of every other platform, which CI does not fetch.
lock:
	$(CARGO) tree --locked --offline > /dev/null

graph: lock
	@graph=$$($(CARGO) tree --locked --offline -e normal,build,features) || exit $$?; \
	if printf '%s\n' "$$graph" | grep -F 'feature "testing"'; then echo "test-only dependency feature in audit graph" >&2; exit 1; fi
	$(CARGO) tree --locked --offline -e normal,build,features -i aptos-vm

test: lock
	$(CARGO) test --locked --offline

# The state audit always exits nonzero: it is not a certificate or an admission gate.
# `run` succeeds only when that exit is the final non-certifying one and a
# report was printed; any earlier verification failure fails `run`.
run: lock graph
	@test -n "$(PARENT)" && test -n "$(BUNDLE)" || { echo "set PARENT and BUNDLE" >&2; exit 2; }
	@dir=$$(mktemp -d) || exit 1; trap 'rm -f "$$dir/out" "$$dir/err"; rmdir "$$dir"' EXIT; \
	rc=0; $(CARGO) run --locked --offline --profile "$(BUILD_PROFILE)" -- "$(PARENT)" "$(BUNDLE)" "$(PROFILE)" > "$$dir/out" 2> "$$dir/err" || rc=$$?; \
	if [ $$rc -ne 1 ] || ! grep -Fxq 'Error: unqualified draft: no verifier certificate or admission decision produced' "$$dir/err"; then cat "$$dir/err" >&2; exit 1; fi; \
	python3 -c 'import json, sys; r = json.load(sys.stdin); sys.exit(0 if r.get("completed") is True and r.get("status") == "UNQUALIFIED_DRAFT_NOT_A_CERTIFICATE" else 1)' < "$$dir/out" && \
	cp "$$dir/out" "$(REPORT)" && echo "audit completed (not a certificate); report: $(REPORT)"

# Compare candidate native declarations with the pinned vendor HEAD release.
abi: graph
	@test -n "$(BUNDLE)" && test -n "$(VENDOR_HEAD)" || { echo "set BUNDLE and VENDOR_HEAD" >&2; exit 2; }
	$(CARGO) run --locked --offline --profile "$(BUILD_PROFILE)" -- compare-native-abi "$(BUNDLE)" "$(VENDOR_HEAD)"
