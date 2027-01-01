<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/cover-dark.png">
  <img src=".github/assets/cover-light.png" alt="agent-guardrails: Checks the commands of a coding agent" width="1280">
</picture>

# agent-guardrails

A hook for Claude Code that reads each Bash command before it runs, and denies it, asks a person or stays silent.

## Status

Small reference version. It is new code with the same ideas as the private configuration that I use, which is larger. The reasons for each choice are on [the workflow page](https://athosandrade.dev/en/projects/agent-workflow/).

## Features

| Answer | When | Examples |
| --- | --- | --- |
| Deny | The command almost never has a legitimate use, or it skips the Git hooks | `rm -rf /`, `mkfs`, `git commit --no-verify` |
| Ask | The command has an effect that a person should confirm | `git push --force`, `git reset --hard`, `terraform apply` |
| Silent | No known risk. The normal permissions of the tool apply | `npm test`, `terraform plan` |

- **It separates text from commands.** A commit message that mentions `rm -rf /` runs nothing, so the hook stays silent. The same text inside `bash -c`, `$(...)` or a heredoc for a shell is a command, so the hook denies it.
- **It fails closed.** When Python is missing, the script crashes or the input is not valid, the call is blocked.
- **When it cannot read a command, it asks.**
- **A denial says why,** so the agent can correct the command.

## Quick start

Requirements: Claude Code, a POSIX shell and Python 3.9 or later. No packages.

```bash
git clone https://github.com/athosandrade/agent-guardrails.git ~/agent-guardrails
```

```bash
python3 ~/agent-guardrails/tests/run.py
```

Then copy the `hooks` block of [`examples/settings.json`](examples/settings.json) to `~/.claude/settings.json`. If you cloned to another folder, change the path. If that file already has hooks, add the entry to the `PreToolUse` list.

## Usage

Send a call to the hook by hand to see its answer. Nothing runs:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"git push --force"}}' | ~/agent-guardrails/hooks/guard.sh
```

To add a tool that changes an environment, edit `DEPLOY` in [`hooks/guard.py`](hooks/guard.py), and add its cases to [`tests/cases.jsonl`](tests/cases.jsonl).

## Architecture

```mermaid
flowchart TD
  A[Agent call] --> B[guard.sh]
  B --> C[guard.py and shell_split.py]
  C -->|deny or ask| D[Answer with the reason]
  C -->|no known risk| E[No answer]
  C -->|crash or unexpected answer| F[Exit code 2: blocked]
```

- `hooks/guard.sh` turns every failure into a block.
- `hooks/shell_split.py` splits the text into the commands that the shell would run.
- `hooks/guard.py` has the rules.

## Limits

- It guards against the mistakes of a cooperative agent, not against someone who hides a command on purpose. It is not a sandbox.
- It reads the text of the command. It does not open scripts, and it does not know the value of a variable. `bash deploy.sh` and `git push origin "$BRANCH"` stay silent.
- It covers only the Bash tool. File edits and MCP tools are out.
- An "ask" protects only when a person answers it.
- The block after a timeout depends on `onFailure` in the settings, and the tests do not cover it.
- The cases prove the answer to known commands. They do not measure incidents avoided.

## Development and tests

```bash
python3 tests/run.py
```

The tests run 165 commands (69 deny, 31 ask, 65 pass) and 9 broken states through `guard.sh`. The broken states remove Python, remove or break the scripts and send invalid input. The commands are only read, never executed. The tests do not start Claude Code.
