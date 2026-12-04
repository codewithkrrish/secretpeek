"""Run secretpeek as a module: python -m secretpeek <path>."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
