#!/usr/bin/env python3
"""Run Scope 12 package-local Go tests through a temporary overlay."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    overlay_sources = {
        root / "internal" / "dhcpd" / "rust_oracle_scope12_test.go": (
            root / "rust" / "oracle" / "home" / "overlay" / "dhcpd_test.go"
        ),
        root / "internal" / "home" / "rust_oracle_scope12_test.go": (
            root / "rust" / "oracle" / "home" / "overlay" / "home_test.go"
        ),
    }
    overlay = {
        "Replace": {str(target): str(source) for target, source in overlay_sources.items()}
    }

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as file:
        json.dump(overlay, file)
        overlay_path = Path(file.name)

    try:
        return subprocess.run(
            [
                "go",
                "test",
                f"-overlay={overlay_path}",
                "-count=1",
                "-run",
                "^TestScope12Oracle",
                "./internal/dhcpd",
                "./internal/home",
            ],
            cwd=root,
            check=False,
        ).returncode
    finally:
        overlay_path.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
