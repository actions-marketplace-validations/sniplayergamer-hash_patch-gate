"""Allow running patch-gate via `python -m patch_gate`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
