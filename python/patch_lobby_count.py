"""Compatibility wrapper for the unified client patcher."""

from __future__ import annotations

import sys

from patch_client import run


def main() -> None:
    sys.exit(run(["--mode", "lobby", *sys.argv[1:]]))


if __name__ == "__main__":
    main()
