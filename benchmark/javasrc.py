"""Find the enclosing class and member (method, constructor or field) of a line of Java source.

Used by ground_truth.py (the class and member of each planted flaw, from its anchor) and by
score.py (the class and member of a finding that reports only a file and line). Line numbers
locate a finding; they are never compared with a flaw's line (decisions D17).

Classes use binary names, as ArchUnit prints them: dev.example.Outer$Inner. Constructors are
`<init>`, static initializers `<clinit>`. Annotations, javadoc and the signature belong to the
member they precede. Lambdas and anonymous classes belong to the member that contains them.
This is a small scanner, not a parser: it is enough for ordinary Spring code.
"""

from __future__ import annotations

import re

TYPE_RE = re.compile(r"\b(class|interface|enum|record)\s+([A-Za-z_]\w*)")
METHOD_RE = re.compile(r"([A-Za-z_]\w*)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?:throws\s+[\w.,\s]+)?$")
PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)


def _blank_comments_and_literals(text: str) -> str:
    """Replace comments, strings, text blocks and char literals with spaces, keeping newlines."""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
        elif two == "/*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
        elif text.startswith('"""', i):
            j = text.find('"""', i + 3)
            j = n if j < 0 else j + 3
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
        else:
            out.append(c)
            i += 1
            continue
        out.append("".join(ch if ch == "\n" else " " for ch in text[i:j]))
        i = j
    return "".join(out)


def _header_name(header: str) -> str:
    """Drop annotations (with arguments) and collapse whitespace."""
    header = re.sub(r"@[\w.]+(\s*\((?:[^()]|\([^()]*\))*\))?", " ", header)
    return " ".join(header.split())


def line_members(text: str) -> list[tuple[str | None, str | None]]:
    """For each line (index 0 = line 1): (class binary name or None, member name or None)."""
    package = PACKAGE_RE.search(text)
    prefix = f"{package.group(1)}." if package else ""
    clean = _blank_comments_and_literals(text)
    result: list[tuple[str | None, str | None] | None] = [None] * (clean.count("\n") + 1)
    # Frames: (kind, class, member); kind is "type", "member" or "block". Blocks inherit their owner.
    stack: list[tuple[str, str | None, str | None]] = []
    header_start = 0
    line = 0

    def owner() -> tuple[str | None, str | None]:
        return (stack[-1][1], stack[-1][2]) if stack else (None, None)

    def in_type_body() -> bool:
        return bool(stack) and stack[-1][0] == "type"

    def assign(start: int, end: int, value: tuple[str | None, str | None]) -> None:
        segment = clean[start:end]
        start += len(segment) - len(segment.lstrip())
        for ln in range(clean.count("\n", 0, start), clean.count("\n", 0, end) + 1):
            result[ln] = value

    for i, c in enumerate(clean):
        if c == "\n":
            if result[line] is None:
                result[line] = owner()
            line += 1
            continue
        if c not in "{;}":
            continue
        header = _header_name(clean[header_start:i])
        if c == "{":
            type_match = TYPE_RE.search(header)
            if type_match and (not stack or in_type_body()):
                outer = owner()[0]
                name = f"{outer}${type_match.group(2)}" if outer else f"{prefix}{type_match.group(2)}"
                stack.append(("type", name, None))
                assign(header_start, i, (name, None))
            elif in_type_body():
                cls = owner()[0]
                simple = cls.rsplit("$", 1)[-1].rsplit(".", 1)[-1]
                method = METHOD_RE.search(header)
                if header == "static":
                    member = "<clinit>"
                elif method:
                    member = "<init>" if method.group(1) == simple else method.group(1)
                else:
                    member = None
                stack.append(("member" if member else "block", cls, member))
                assign(header_start, i, (cls, member))
            else:
                stack.append(("block", *owner()))
        elif c == ";":
            if in_type_body() and header:
                method = METHOD_RE.search(header)
                if method and "=" not in header:
                    name = method.group(1)
                else:
                    last = re.search(r"([A-Za-z_]\w*)\s*$", header.split("=", 1)[0])
                    name = last.group(1) if last else None
                assign(header_start, i, (owner()[0], name))
        else:  # }
            if stack:
                kind, cls, member = stack.pop()
                if kind == "member":
                    result[line] = (cls, member)
                elif kind == "type":
                    result[line] = (cls, None)
        header_start = i + 1
    if result[line] is None:
        result[line] = owner()
    return [r or (None, None) for r in result]


def enclosing(text: str, line: int) -> tuple[str | None, str | None]:
    """(class, member) of 1-based `line`; (None, None) when outside any type."""
    members = line_members(text)
    if 1 <= line <= len(members):
        return members[line - 1]
    return (None, None)
