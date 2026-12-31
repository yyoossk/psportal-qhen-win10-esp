# -*- coding: utf-8 -*-
"""Headless smoke test wrapper: runs app.py --smoke logic without a display."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import app  # noqa: E402

if __name__ == "__main__":
    lines = app.run_smoke()
    print("\n".join(lines))
    raise SystemExit(0 if lines and lines[-1] == "SMOKE-OK" else 1)
