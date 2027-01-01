#!/bin/sh
# Entry point of the PreToolUse hook. It fails closed: when the check cannot run or
# gives an unexpected answer, exit code 2 blocks the call.
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || { echo "agent-guardrails: cannot find its folder, so the call is blocked." >&2; exit 2; }
out=$(python3 -I "$dir/guard.py")
code=$?
if [ "$code" -ne 0 ]; then
  echo "agent-guardrails: the check failed, so the call is blocked." >&2
  exit 2
fi
case $out in
  PASS) exit 0 ;;
  '{"hookSpecificOutput"'*) printf '%s\n' "$out" ;;
  *) echo "agent-guardrails: unexpected answer, so the call is blocked." >&2; exit 2 ;;
esac
