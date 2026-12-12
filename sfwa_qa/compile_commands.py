"""Read actual C/C++ dependencies for one compilation database entry."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path


def dependency_paths(rule: str, directory: Path) -> set[Path]:
    """Read the first Make dependency rule, ignoring any following -MP targets."""
    first = rule.replace("\\\n", " ").partition("\n")[0]
    _, separator, body = first.partition(":")
    if not separator or not body.strip():
        raise ValueError("Missing compiler dependency rule")
    return {(directory / name).resolve() for name in shlex.split(body)}


def compiler_dependencies(args: list[str], directory: Path) -> set[Path]:
    """Ask the preprocessor about this exact variant without replacing build outputs."""
    cmd = [args[0]]
    tokens = iter(args[1:])
    for token in tokens:
        if token in ("-o", "-MF", "-MT", "-MQ", "-MJ"):
            next(tokens, None)
        elif token not in ("-c", "-MD", "-MMD", "-MP", "-M", "-MM", "-MG") and not token.startswith(
            ("-MF", "-MT", "-MQ", "-MJ")
        ):
            cmd.append(token)
    result = subprocess.run([*cmd, "-M", "-MG", "-MF", "-"], cwd=directory, capture_output=True, text=True,
                            check=True)
    return dependency_paths(result.stdout, directory)
