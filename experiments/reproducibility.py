"""
ACSO v2 — Experiment Reproducibility Metadata.
"""

from __future__ import annotations

import datetime
import os
import platform
import subprocess
import sys
from typing import Any


def get_git_commit() -> str:
    """Return the current git commit hash if available."""
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return "UNKNOWN"


def get_cpu_info() -> str:
    """Attempt to extract CPU details in a cross-platform manner."""
    try:
        if platform.system() == "Windows":
            return platform.processor()
        elif platform.system() == "Darwin":
            res = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                stdout=subprocess.PIPE,
                text=True,
                check=False,
            )
            if res.returncode == 0:
                return res.stdout.strip()
        elif platform.system() == "Linux":
            with open("/proc/cpuinfo", "r") as f:
                for line in f:
                    if "model name" in line:
                        return line.split(":")[1].strip()
    except Exception:
        pass
    return platform.machine()


def get_reproducibility_metadata(seed: int) -> dict[str, Any]:
    """Compile a complete metadata dictionary for reproducibility."""
    return {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "python_version": sys.version,
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "cpu": get_cpu_info(),
        "random_seed": seed,
        "git_commit": get_git_commit(),
        "config_version": "1.0",
    }
