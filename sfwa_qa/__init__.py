"""SFWA centralized embedded C/C++ QA & verification toolkit."""

from pathlib import Path

__version__ = "0.2.0"

QA_ROOT = Path(__file__).resolve().parent.parent
CONFIGS_DIR = QA_ROOT / "configs"
CMAKE_DIR = QA_ROOT / "cmake"
TARGET_DIR = QA_ROOT / "target"
