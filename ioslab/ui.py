"""Tiny terminal helpers: no dependencies, no colour that breaks pipes."""

from __future__ import annotations

import sys
from collections.abc import Iterable, Sequence

STATUS_GLYPH = {"ok": " ok ", "warn": "warn", "fail": "FAIL", "info": "info", "skip": "skip"}


def _width(text: str) -> int:
    return len(text)


def table(headers: Sequence[str], rows: Iterable[Sequence[object]], *, indent: int = 0) -> str:
    """Render an aligned plain-text table."""
    body = [[("" if cell is None else str(cell)) for cell in row] for row in rows]
    widths = [_width(h) for h in headers]
    for row in body:
        for index, cell in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], _width(cell))

    pad = " " * indent
    lines = [pad + "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()]
    lines.append(pad + "  ".join("-" * widths[i] for i in range(len(headers))))
    for row in body:
        cells = [cell.ljust(widths[i]) if i < len(widths) - 1 else cell for i, cell in enumerate(row[: len(widths)])]
        lines.append((pad + "  ".join(cells)).rstrip())
    return "\n".join(lines)


def kv(pairs: Iterable[tuple[str, object]], *, indent: int = 0) -> str:
    items = [(str(k), "" if v is None else str(v)) for k, v in pairs]
    if not items:
        return ""
    width = max(len(k) for k, _ in items)
    pad = " " * indent
    return "\n".join(f"{pad}{k.ljust(width)}  {v}".rstrip() for k, v in items)


def heading(text: str, *, level: int = 2) -> str:
    return f"{'#' * level} {text}"


def status(ok: bool, good: str = "ok", bad: str = "fail") -> str:
    return good if ok else bad


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr)


def banner(text: str) -> str:
    rule = "=" * max(4, len(text))
    return f"{rule}\n{text}\n{rule}"


def bar(count: int, total: int, *, width: int = 24) -> str:
    if total <= 0:
        return ""
    filled = int(round(width * count / total))
    return "[" + "#" * filled + "." * (width - filled) + "]"
