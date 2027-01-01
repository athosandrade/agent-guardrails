"""Reads one PreToolUse call of the Bash tool from stdin and prints the decision.

deny: almost never has a legitimate use, or skips the checks of Git.
ask:  has an effect that a person should confirm.
PASS: no known risk. The normal permissions of the tool apply.
"""
import json
import os
import re
import sys

# python3 -I does not add the folder of the script to the import path.
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from shell_split import Unreadable, split  # noqa: E402

ROOTS = re.compile(r"(/|/\*|~|~/|~/\*|\$HOME|\$\{HOME\}|\$HOME/|\$\{HOME\}/|\$HOME/\*|\$\{HOME\}/\*|/\.|/\.\.)")
DISK = re.compile(r"/dev/(sd|hd|vd|xvd|nvme|mmcblk|r?disk)")
FORK_BOMB = re.compile(r"(?<![^\s;&|])([^\s;&|(){}]{1,40})\s*\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1")
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
# Commands that run another command: the options that take a value, and the number of their own arguments.
WRAPPERS = {
    "sudo": ("ugCDhpRrTt", 0), "doas": ("uC", 0), "env": ("uCS", 0), "time": ("fo", 0), "nohup": ("", 0),
    "nice": ("n", 0), "command": ("", 0), "exec": ("a", 0), "builtin": ("", 0), "stdbuf": ("ioe", 0),
    "timeout": ("ks", 1), "xargs": ("aEdIiLlnPs", 0), "setsid": ("", 0), "coproc": ("", 0), "watch": ("n", 0),
}
GIT_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path"}
VERIFIED = {"commit", "push", "merge", "cherry-pick", "rebase", "am", "pull"}
# Tool: the words that change something outside the repository. An empty set means every use.
DEPLOY = {
    "terraform": {"apply", "destroy", "import"}, "tofu": {"apply", "destroy", "import"},
    "pulumi": {"up", "destroy", "import"},
    "kubectl": {"apply", "create", "delete", "patch", "replace", "scale", "edit", "drain", "exec", "set", "rollout"},
    "helm": {"install", "upgrade", "uninstall", "rollback"},
    "vercel": {"deploy", "promote", "rollback", "remove", "rm"}, "netlify": {"deploy"},
    "wrangler": {"deploy", "delete", "rollback"}, "firebase": {"deploy"}, "fly": {"deploy"}, "flyctl": {"deploy"},
}
KUBECTL_READ = {"status", "history"}


class Decision(Exception):
    def __init__(self, kind, reason):
        self.kind, self.reason = kind, reason


def deny(reason):
    raise Decision("deny", reason)


def check(text, asks, depth=0):
    """Raises a denial. Adds each question to asks, because a later denial wins."""
    if depth > 8:
        raise Unreadable("too many levels")
    if FORK_BOMB.search(text):
        deny("This is a fork bomb.")
    for cmd in split(text):
        for target in cmd.writes:
            if DISK.match(target):
                deny("This writes directly to a disk.")
        words = unwrap(cmd.words, asks, depth)
        if not words:
            continue
        name, args = os.path.basename(words[0]), words[1:]
        if name.startswith("$"):
            asks.append("The name of the command is in a variable, so the guard cannot read it.")
        elif name == "eval":
            check(" ".join(args), asks, depth + 1)
        elif name in SHELLS:
            check_shell(args, cmd.stdin, asks, depth)
        elif name == "git":
            check_git(args, asks)
        elif name == "gh" and args[:2] == ["pr", "merge"]:
            asks.append("This merges a pull request.")
        elif name in DEPLOY:
            check_deploy(name, args, asks)
        elif name == "find":
            check_find(args, asks, depth)
        else:
            check_disk(name, args, asks)


def unwrap(words, asks, depth):
    """Removes VAR=value, sudo, env, xargs and others before the real command."""
    words = list(words)
    while words:
        if re.match(r"[A-Za-z_]\w*\+?=", words[0]):
            check_variable(words.pop(0))
            continue
        name = os.path.basename(words[0])
        if name not in WRAPPERS:
            return words
        if name == "command" and words[1:2] in (["-v"], ["-V"]):
            return []
        valued, own = WRAPPERS[name]
        words.pop(0)
        while words and words[0].startswith("-") and words[0] != "-":
            option = words.pop(0)
            if option == "--":
                break
            if name == "env" and option.startswith(("-S", "--split-string")):
                rest = option[2:] if option.startswith("-S") else option.partition("=")[2]
                check(" ".join([rest] + words), asks, depth + 1)
                return []
            if not option.startswith("--") and option[-1] in valued and words:
                words.pop(0)
        del words[:own]
        if name == "watch":
            check(" ".join(words), asks, depth + 1)
            return []
    return words


def check_variable(assignment):
    name, _, value = assignment.partition("=")
    if name.startswith("GIT_CONFIG") and "hookspath" in value.lower():
        deny("This turns off the Git hooks. Run the command without it.")
    if (name, value) in {("HUSKY", "0"), ("HUSKY_SKIP_HOOKS", "1")}:
        deny("This turns off the Git hooks. Run the command without it.")


def check_shell(args, stdin, asks, depth):
    for i, arg in enumerate(args):
        if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", arg):
            rest = [a for a in args[i + 1:] if not re.match(r"[-+][a-zA-Z]", a)]
            if rest:
                check(rest[0], asks, depth + 1)
            return
    if stdin:
        check(stdin, asks, depth + 1)
    elif not any(not a.startswith("-") for a in args) and "--version" not in args:
        asks.append("This shell runs text from a pipe, which the guard cannot read.")


def short(args, letter):
    return any(re.match(r"-[a-zA-Z]", a) and letter in a for a in args)


def check_disk(name, args, asks):
    paths = [a for a in args if not a.startswith("-")]
    recursive = short(args, "r") or short(args, "R") or "--recursive" in args
    if name in ("rm", "chmod", "chown") and recursive:
        for path in paths:
            if ROOTS.fullmatch(re.sub(r"/+", "/", path)):
                deny(f"This changes the whole disk or the home folder with {name}. Use the exact path.")
            if name == "rm" and path in ("*", ".", "..", "./", "./*", "../", "../*"):
                asks.append("This deletes a whole folder without its name.")
    elif name.startswith("mkfs"):
        deny("This formats a disk.")
    elif name == "dd" and any(a.startswith("of=") and DISK.match(a[3:]) for a in args):
        deny("This writes directly to a disk.")
    elif name == "tee" and any(DISK.match(p) for p in paths):
        deny("This writes directly to a disk.")


def check_find(args, asks, depth):
    start = [a for a in args[:1] if ROOTS.fullmatch(a)]
    if start and "-delete" in args:
        deny("This deletes files from the whole disk or the home folder.")
    for i, arg in enumerate(args):
        if arg in ("-exec", "-execdir", "-ok", "-okdir"):
            inner = [start[0] if start and a == "{}" else a for a in args[i + 1:]]
            end = next((n for n, a in enumerate(inner) if a in (";", "+")), len(inner))
            check(" ".join(_quote(a) for a in inner[:end]), asks, depth + 1)


def _quote(word):
    return "'" + word.replace("'", "'\\''") + "'"


def check_git(args, asks):
    args = list(args)
    while args and args[0].startswith("-"):
        option = args.pop(0)
        value = args.pop(0) if option in GIT_VALUE and args else option
        if "core.hookspath" in value.lower():
            deny("This turns off the Git hooks. Run the command without it.")
    if not args:
        return
    verb, rest = args[0], args[1:]
    if "--" in rest:
        rest = rest[:rest.index("--")]
    if verb == "config":
        values = [a for a in rest if not a.startswith("-")]
        at = next((i for i, a in enumerate(values) if a.lower() == "core.hookspath"), None)
        reads = {"--get", "--get-all", "--unset", "--unset-all"} & set(rest) or values[:1] in (["get"], ["unset"])
        if at is not None and not reads and len(values) > at + 1:
            deny("This changes the folder of the Git hooks.")
    if verb in VERIFIED and skips_checks(verb, rest):
        deny(f"This skips the Git hooks. Run git {verb} without that option and fix what the hook reports.")
    if verb == "push":
        if short(rest, "f") or any(a.startswith(("--force", "--mirror")) or a.startswith("+") for a in rest):
            asks.append("This can rewrite the history of the remote.")
        elif short(rest, "d") or "--delete" in rest or any(re.match(r":.", a) for a in rest):
            asks.append("This deletes a branch or a tag of the remote.")
    elif verb == "reset" and "--hard" in rest:
        asks.append("This discards the changes that are not committed.")
    elif verb == "clean" and (short(rest, "f") or "--force" in rest):
        asks.append("This deletes files that Git does not track.")


def skips_checks(verb, args):
    message = False
    for arg in args:
        if message:  # the value of -m or -F is text, not an option
            message = False
        # Git accepts a unique start of a long option, such as --no-veri.
        elif re.fullmatch(r"--no-v(e(r(i(f(y)?)?)?)?)?", arg):
            return True
        elif arg in ("--message", "--file", "--author", "--date", "--trailer", "--strategy", "--push-option"):
            message = True
        elif re.match(r"-[a-zA-Z]", arg):
            for i, letter in enumerate(arg[1:], 2):
                if letter == "n" and verb == "commit":
                    return True
                if letter in "mFCctXso" and not (verb == "commit" and letter in "sXo"):
                    message = i == len(arg)
                    break
    return False


def check_deploy(name, args, asks):
    plain = [a for a in args if not a.startswith("-")]
    if "--help" in args or "-h" in args:
        return
    if name == "kubectl" and "rollout" in plain and KUBECTL_READ & set(plain):
        return
    if any(a.startswith("--dry-run") and a != "--dry-run=none" for a in args):
        return
    if DEPLOY[name] & set(plain) or (name == "vercel" and (not plain or "--prod" in args)):
        asks.append(f"This {name} command can change an environment.")


def decide(call):
    if call.get("tool_name") != "Bash":
        return None
    command = call["tool_input"]["command"]
    if not isinstance(command, str):
        raise TypeError("command is not text")
    asks = []
    try:
        check(command, asks)
    except Decision as decision:
        return decision.kind, decision.reason
    except Unreadable:
        asks.append("The guard cannot read this command.")
    return ("ask", asks[0]) if asks else None


def main():
    result = decide(json.load(sys.stdin))
    if result is None:
        print("PASS")
        return
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": result[0], "permissionDecisionReason": result[1]}}))


if __name__ == "__main__":
    main()
