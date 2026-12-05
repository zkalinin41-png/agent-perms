"""Fatal CLI errors: one line on stderr and exit code 1, never a traceback."""
from __future__ import annotations

import sys
from typing import NoReturn


def fail(msg: str) -> NoReturn:
    print(msg, file=sys.stderr)
    raise SystemExit(1)
