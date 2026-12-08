#!/usr/bin/env bash
# tests/ops/run.sh — tests of the ops host tools. Exit 0 = PASS.
# Runs on a workstation from a plain legatto-node checkout; no server, no secrets; Docker required
# (except for pqguard alone).
#
#   contract   tool constants and lists vs contract/contract.yml
#   health     legatto-health --dry-run allowlist and expressions, PII negative tests,
#              down conditions, push through a CONNECT proxy to TLS Kuma
#   recovery   legatto-recovery-pack generate -> verify, card QR/text decoding
#   export     legatto-export start -> run -> prune, archive round trip with the passphrase
#   lockdown   legatto-lockdown enable/disable/blackbox, seal -> unseal round trip with the pinned age
#              (post-quantum recipients only; versions.yml legatto_host_binaries.age in the image)
#   backup     legatto-pgdump + legatto-restore-test on the pinned supabase/postgres image
#   pqguard    no classical-only key exchange in production code (sealed box, age X25519 keys,
#              bare X25519, LGF1 key names; docs/SECURITY.md §9); host python3 + git
#
# LEGATTO_OPS_TESTS="health backup" runs a subset.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
SUITES=${LEGATTO_OPS_TESTS:-pqguard contract health recovery export lockdown backup}
IMAGE=legatto-ops-test:local
failed=()

py_in_image() {
	docker run --rm -v "$REPO:/repo:ro" -e REPO=/repo -e PYTHONDONTWRITEBYTECODE=1 -w /repo "$IMAGE" \
		python3 -W error::ResourceWarning "$@"
}

if [[ " $SUITES " != " pqguard " ]]; then
	command -v docker >/dev/null 2>&1 || { echo "tests/ops: docker is required" >&2; exit 1; }
	docker build -q -t "$IMAGE" -f "$HERE/Dockerfile" --build-context contract="$REPO/contract" "$HERE" >/dev/null || { echo "tests/ops: image build failed" >&2; exit 1; }
fi

for suite in $SUITES; do
	echo "== ops/$suite"
	case $suite in
	pqguard) REPO="$REPO" python3 "$HERE/test_pq_guard.py" ;;
	contract) py_in_image tests/ops/test_contract.py ;;
	health) py_in_image tests/ops/test_health.py ;;
	recovery) py_in_image tests/ops/test_recovery_pack.py ;;
	export) py_in_image tests/ops/test_export.py ;;
	lockdown) py_in_image tests/ops/test_lockdown.py ;;
	backup) bash "$HERE/test_backup.sh" ;;
	*) echo "unknown suite $suite" >&2; false ;;
	esac
	rc=$?
	if ((rc == 0)); then echo "PASS ops/$suite"; else echo "FAIL ops/$suite (exit $rc)"; failed+=("$suite"); fi
done

if ((${#failed[@]})); then
	echo "tests/ops: FAILED: ${failed[*]}"
	exit 1
fi
echo "tests/ops: all suites passed ($SUITES)"
