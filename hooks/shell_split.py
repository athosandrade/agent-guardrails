"""Splits a shell command into the simple commands that it runs.

It is not a full shell parser. It knows quotes, separators, groups, substitutions and
heredocs. When it cannot read a command, it raises Unreadable and the guard asks.
"""
import re
from dataclasses import dataclass, field


class Unreadable(Exception):
    pass


@dataclass
class Command:
    words: list = field(default_factory=list)
    writes: list = field(default_factory=list)  # targets of > and >>
    stdin: str = ""  # body of a heredoc or here-string


MAX_DEPTH = 12
REDIRECT = re.compile(r"&>>|&>|<<<|<<-|<<|<>|>>|>\||>&|<&|<|>")
ARITHMETIC = re.compile(r"\$\(\((?:[^()`$]|\$\w)*\)\)")


def split(text, depth=0):
    """Returns every simple command, also the ones inside $(), `` and <()."""
    return _Reader(text.replace("\\\n", ""), depth).read()


class _Reader:
    def __init__(self, text, depth, start=0):
        if depth > MAX_DEPTH:
            raise Unreadable("too many levels")
        self.s, self.i, self.depth = text, start, depth
        self.found, self.cmd = [], Command()
        self.quoted = False
        self.word, self.redirect, self.heredocs = None, None, []

    def read(self, nested=False):
        """With nested, stops after the parenthesis that closes the group."""
        s, level = self.s, 0
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r":
                self.end_word()
                self.i += 1
            elif c == "\n":
                self.end_command()
                self.i += 1
                self.read_heredocs()
            elif c == "#" and self.word is None:
                end = s.find("\n", self.i)
                self.i = len(s) if end < 0 else end
            elif s.startswith(("<(", ">("), self.i):
                self.i += 1
                self.add(self.nested_paren())
            elif c in "<>" or s.startswith("&>", self.i):
                self.start_redirect()
            elif c in ";|&()":
                self.end_command()
                self.i += 1
                level += (c == "(") - (c == ")")
                if nested and level < 0:
                    nested = False
                    break
            else:
                self.read_piece()
        self.end_command()
        if self.heredocs:
            raise Unreadable("heredoc without a body")
        if nested:
            raise Unreadable("open parenthesis")
        return self.found

    def add(self, text):
        self.word = (self.word or "") + text

    def end_word(self):
        if self.word is None:
            return
        word, self.word = self.word, None
        kind, self.redirect = self.redirect, None
        if kind is None:
            if word in ("{", "}", "!", "then", "do", "else", "elif", "if", "while", "until") and not self.cmd.words:
                return
            self.cmd.words.append(word)
        elif kind in ("<<", "<<-"):
            self.heredocs.append((self.cmd, word, kind == "<<-", self.quoted))
        elif kind == "<<<":
            self.cmd.stdin += word
        elif kind != "<":
            self.cmd.writes.append(word)

    def end_command(self):
        self.end_word()
        if self.redirect:
            raise Unreadable("redirect without a target")
        if self.cmd.words or self.cmd.writes:
            self.found.append(self.cmd)
        self.cmd = Command()

    def start_redirect(self):
        # The 2 of 2> is a file descriptor, not a word.
        if self.word is not None and self.word.isdigit():
            self.word = None
        self.end_word()
        op = REDIRECT.match(self.s, self.i).group()
        self.i += len(op)
        self.redirect, self.quoted = op, False

    def read_piece(self):
        s, c = self.s, self.s[self.i]
        if c == "\\":
            self.add(s[self.i + 1:self.i + 2])
            self.quoted = True
            self.i += 2
        elif c == "'":
            end = s.find("'", self.i + 1)
            if end < 0:
                raise Unreadable("open quote")
            self.add(s[self.i + 1:end])
            self.quoted = True
            self.i = end + 1
        elif s.startswith("$'", self.i):
            m = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S).match(s, self.i)
            if not m:
                raise Unreadable("open quote")
            try:
                self.add(m[1].encode("latin-1", "backslashreplace").decode("unicode_escape"))
            except UnicodeDecodeError:
                raise Unreadable("unknown escape")
            self.i = m.end()
        elif c == '"':
            self.quoted = True
            self.i += 1
            self.double_quote()
        elif c == "`":
            self.backtick()
        elif s.startswith("$(", self.i):
            self.substitution()
        else:
            self.add(c)
            self.i += 1

    def substitution(self):
        arithmetic = ARITHMETIC.match(self.s, self.i)
        if arithmetic:
            self.add("0")
            self.i = arithmetic.end()
        else:
            self.i += 1
            self.add(self.nested_paren())

    def double_quote(self, stop='"'):
        s = self.s
        self.add("")
        while self.i < len(s):
            c = s[self.i]
            if c == stop:
                self.i += 1
                return
            if c == "\\" and s[self.i + 1:self.i + 2] in ('"', "\\", "$", "`"):
                self.add(s[self.i + 1])
                self.i += 2
            elif c == "`":
                self.backtick()
            elif s.startswith("$(", self.i):
                self.substitution()
            else:
                self.add(c)
                self.i += 1
        if stop:
            raise Unreadable("open quote")

    def backtick(self):
        m = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S).match(self.s, self.i)
        if not m:
            raise Unreadable("open backtick")
        self.found += split(re.sub(r"\\([`\\$])", r"\1", m[1]), self.depth + 1)
        self.add("$(...)")
        self.i = m.end()

    def nested_paren(self):
        """Reads the commands inside the (...) at the current place."""
        inner = _Reader(self.s, self.depth + 1, self.i + 1)
        self.found += inner.read(nested=True)
        self.i = inner.i
        return "$(...)"

    def read_heredocs(self):
        for cmd, mark, tabs, quoted in self.heredocs:
            body = []
            while True:
                if self.i >= len(self.s):
                    raise Unreadable("heredoc without an end")
                end = self.s.find("\n", self.i)
                end = len(self.s) if end < 0 else end
                line = self.s[self.i:end]
                self.i = end + 1
                if (line.lstrip("\t") if tabs else line) == mark:
                    break
                body.append(line)
            text = "\n".join(body)
            cmd.stdin += text
            if not quoted:  # $() and `` run in an unquoted heredoc
                inner = _Reader(text, self.depth + 1)
                inner.double_quote(stop=None)
                self.found += inner.found
        self.heredocs = []
