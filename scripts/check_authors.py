#!/usr/bin/env python3
"""Fail unless every commit carries the repository owner's identity.

Usage: python3 scripts/check_authors.py [git-log revision arguments, default HEAD]

Exit 0 when every author and co-author email is the owner's, and every committer email is the
owner's or GitHub's ``noreply@github.com`` (merges made on the website). Exit 1 with one line per
problem otherwise. Exit 2 if ``git log`` fails or finds no commits: the check fails closed.
Standard library only.
"""

from __future__ import annotations

import re
import subprocess
import sys

OWNER_EMAILS = frozenset(
    {"amanyadavmhow2@gmail.com", "141989801+aman4563@users.noreply.github.com"}
)
COMMITTER_EMAILS = OWNER_EMAILS | {"noreply@github.com"}
CO_AUTHOR = re.compile(r"^\s*co-authored-by:(.*)$", re.IGNORECASE | re.MULTILINE)
EMAIL = re.compile(r"<([^<>]*)>")
FORMAT = "%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e"
TIMEOUT_S = 120


def problems(log: str) -> list[str]:
    """One line per identity problem in ``git log --format=FORMAT`` output."""
    found: list[str] = []
    for record in log.split("\x1e"):
        if not record.strip():
            continue
        fields = record.lstrip("\n").split("\x1f")
        if len(fields) != 6:
            raise ValueError("unparseable git log record")
        sha, _, author, _, committer, message = fields
        short = sha[:12]
        if author.lower() not in OWNER_EMAILS:
            found.append(f"{short}: author email {author!r} is not the owner's")
        if committer.lower() not in COMMITTER_EMAILS:
            found.append(f"{short}: committer email {committer!r} is not the owner's")
        for trailer in CO_AUTHOR.findall(message):
            email = EMAIL.search(trailer)
            if email is None or email.group(1).lower() not in OWNER_EMAILS:
                found.append(f"{short}: co-author {trailer.strip()!r} is not the owner")
    return found


def main(argv: list[str]) -> int:
    try:
        log = subprocess.run(
            ["git", "log", f"--format={FORMAT}", *(argv or ["HEAD"]), "--"],
            capture_output=True,
            check=True,
            timeout=TIMEOUT_S,
        ).stdout.decode("utf-8", "replace")
        if not log.strip():
            raise ValueError("git log found no commits")
        found = problems(log)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"check-authors: {exc}", file=sys.stderr)
        return 2
    for line in found:
        print(line)
    print(f"check-authors: {log.count(chr(0x1E))} commits, {len(found)} problems", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
