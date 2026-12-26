#!/usr/bin/env bash
# Run a few test files side by side and list every sentence that stayed open or was refuted while they ran.
#   bash knowledge_base/handoffs/session_13/tools/runot.sh test_open_statements test_crypto_and_bundles
# From the project root, at most six names at a time (14 GB laptop). Results go to outputs/ot/<name>.out.
export PYTHONPATH=. PYTHONIOENCODING=utf-8
here="$(dirname "$0")"; out=outputs/ot; mkdir -p "$out"
for t in "$@"; do timeout 200 .venv/Scripts/python.exe -B "$here/open.py" "tests/$t.py" > "$out/$t.out" 2>&1 & done; wait
for t in "$@"; do echo "$t: $(grep -E " passed| failed" "$out/$t.out" | tail -1 | tr -d '=')"; grep -h "^FAILED" "$out/$t.out" | cut -c1-200; done
