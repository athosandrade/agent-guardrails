"""Runs every case through hooks/guard.sh, as the agent does, and then breaks the hook on purpose."""
import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "hooks" / "guard.sh"


def run(stdin, guard=GUARD, env=None):
    return subprocess.run(["/bin/sh", str(guard)], input=stdin, capture_output=True, text=True, env=env, timeout=30)


def decision(command):
    result = run(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}))
    if result.returncode:
        return f"exit {result.returncode}"
    return json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] if result.stdout else "pass"


def fail_closed():
    """Each broken state must give exit code 2, which blocks the call."""
    good = json.dumps({"tool_name": "Bash", "tool_input": {"command": "npm test"}})
    yield "empty input", run("")
    yield "input is not JSON", run("npm test")
    yield "call without a command", run('{"tool_name": "Bash", "tool_input": {}}')
    with tempfile.TemporaryDirectory() as tmp:
        tools = Path(tmp, "bin")
        tools.mkdir()
        os.symlink(shutil.which("dirname"), tools / "dirname")
        yield "python3 is missing", run(good, env={"PATH": str(tools)})
        for name, file, text in [
            ("guard.py is missing", "guard.py", None),
            ("shell_split.py is missing", "shell_split.py", None),
            ("guard.py crashes", "guard.py", "raise SystemExit(1)"),
            ("guard.py prints nothing", "guard.py", ""),
            ("guard.py prints something else", "guard.py", "print('hello')"),
        ]:
            copy = Path(tmp, name.replace(" ", "-"))
            shutil.copytree(ROOT / "hooks", copy)
            (copy / file).unlink() if text is None else (copy / file).write_text(text)
            yield name, run(good, guard=copy / "guard.sh")


def main():
    cases = [json.loads(line) for line in (ROOT / "tests" / "cases.jsonl").read_text().splitlines()]
    with ThreadPoolExecutor(4) as pool:
        got = list(pool.map(lambda c: decision(c["command"]), cases))
    failed = 0
    for case, answer in zip(cases, got):
        if answer != case["expect"]:
            failed += 1
            print(f"FAIL expected {case['expect']}, got {answer}: {case['command']!r}")
    broken = list(fail_closed())
    for name, result in broken:
        if result.returncode != 2:
            failed += 1
            print(f"FAIL {name}: exit {result.returncode}, expected 2")
    count = Counter(c["expect"] for c in cases)
    print(f"{len(cases)} commands ({count['deny']} deny, {count['ask']} ask, {count['pass']} pass) "
          f"and {len(broken)} broken states: {failed} failed")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
