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
    return {(directory / name.replace("$$", "$")).resolve() for name in shlex.split(body)}


def compiler_options(args: list[str]) -> list[str]:
    """Preserve preprocessing flags while removing the build's output and dependency options."""
    cmd = [args[0]]
    tokens = iter(args[1:])
    for token in tokens:
        if token in ("-o", "--output", "-MF", "-MT", "-MQ", "-MJ", "-serialize-diagnostics"):
            next(tokens, None)
        elif token not in ("-c", "-MD", "-MMD", "-MP", "-M", "-MM", "-MG", "-save-temps") and not token.startswith(
            ("-o", "--output=", "-MF", "-MT", "-MQ", "-MJ", "-Wp,-MD,", "-Wp,-MMD,", "-save-temps=")
        ):
            cmd.append(token)
    return cmd


def compiler_dependencies(args: list[str], directory: Path) -> set[Path]:
    """Ask the preprocessor about this exact variant without replacing build outputs."""
    cmd = compiler_options(args)
    result = subprocess.run([*cmd, "-M", "-MG", "-MF", "-"], cwd=directory, capture_output=True, text=True,
                            check=True)
    return dependency_paths(result.stdout, directory)


def response_files(args: list[str], directory: Path) -> set[Path]:
    """Compiler dependency rules omit flags read from @response files."""
    pending = [arg[1:] for arg in args if arg.startswith("@")]
    files = set()
    while pending:
        path = (directory / pending.pop()).resolve()
        if path in files or not path.is_file():
            continue
        files.add(path)
        try:
            nested = shlex.split(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"Cannot inspect compiler response file {path}: {exc}") from exc
        pending.extend(arg[1:] for arg in nested if arg.startswith("@"))
    return files
