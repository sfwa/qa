"""SFWA centralized embedded C/C++ QA & verification toolkit."""

from pathlib import Path

__version__ = "0.4.0"

# Wheels bundle runtime assets inside sfwa_qa. Source and editable installs
# retain the repository layout used by the container and composite action.
_PACKAGE = Path(__file__).resolve().parent
QA_ROOT = _PACKAGE if (_PACKAGE / "configs").is_dir() else _PACKAGE.parent
CONFIGS_DIR = QA_ROOT / "configs"
CMAKE_DIR = QA_ROOT / "cmake"
TARGET_DIR = QA_ROOT / "target"
