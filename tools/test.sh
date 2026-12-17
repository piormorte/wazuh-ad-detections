#!/usr/bin/env bash
# Start a throwaway Wazuh manager, load the rules and replay tests/cases.json
# through wazuh-logtest. Used locally and in CI. Extra arguments go to
# run_cases.py (for example --dump, or --only NAME).
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: keep container paths as they are

IMAGE="${WAZUH_IMAGE:-wazuh/wazuh-manager:4.14.11}"
NAME="wazuh-ad-test-$$"
ROOT="$(cd "$(dirname "$0")/.." && (pwd -W 2>/dev/null || pwd))"
PY=/var/ossec/framework/python/bin/python3
# RULES_DIR lets tools/mutate.py test a changed copy without touching rules/.
RULES_DIR="${RULES_DIR:-$ROOT/rules}"

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

wait_for_analysisd() {
  for _ in $(seq 1 90); do
    if docker exec "$NAME" bash -c '/var/ossec/bin/wazuh-control status 2>/dev/null | grep -q "wazuh-analysisd is running" && [ -S /var/ossec/queue/sockets/logtest ]'; then
      sleep 3
      return 0
    fi
    sleep 2
  done
  echo "wazuh-analysisd did not start" >&2
  docker exec "$NAME" tail -n 40 /var/ossec/logs/ossec.log >&2 || true
  return 1
}

echo "Starting $IMAGE"
# analysisd raises its open-file limit to 458752 at start and logs an ERROR
# when it cannot (the GitHub runner default is lower), so allow it up front.
docker run -d --ulimit nofile=458752:458752 --name "$NAME" "$IMAGE" >/dev/null
wait_for_analysisd

docker cp "$ROOT/decoders/0005-test_windows_eventchannel.xml" "$NAME:/var/ossec/ruleset/decoders/"
for f in "$RULES_DIR"/*.xml; do docker cp "$f" "$NAME:/var/ossec/etc/rules/"; done
docker cp "$ROOT/tools/run_cases.py" "$NAME:/tmp/run_cases.py"
docker cp "$ROOT/tests/cases.json" "$NAME:/tmp/cases.json"
docker exec "$NAME" bash -c 'chown wazuh:wazuh /var/ossec/ruleset/decoders/*.xml /var/ossec/etc/rules/*.xml'

# Mark the log so only errors from the restart with our files are checked.
docker exec "$NAME" bash -c 'echo "=== ad-rules-test restart ===" >> /var/ossec/logs/ossec.log'
docker exec "$NAME" /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true
wait_for_analysisd

errors=$(docker exec "$NAME" bash -c "sed -n '/=== ad-rules-test restart ===/,\$p' /var/ossec/logs/ossec.log | grep -E 'wazuh-(analysisd|testrule).*(ERROR|CRITICAL|WARNING)' || true")
if [ -n "$errors" ]; then
  echo "wazuh-analysisd reported problems while loading the rules:" >&2
  echo "$errors" >&2
  exit 1
fi
echo "Rules loaded without errors or warnings"

docker exec "$NAME" "$PY" /tmp/run_cases.py /tmp/cases.json "$@"
