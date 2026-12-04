"""Run a LOHA module with an isolated, package-owned import path."""

from __future__ import annotations

import runpy
import sys
import sysconfig
from pathlib import Path
from typing import Sequence


def _package_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _stdlib_paths() -> list[str]:
    paths: list[str] = []
    configured = sysconfig.get_paths()
    for key in ("stdlib", "platstdlib"):
        candidate = configured.get(key)
        if candidate and candidate not in paths:
            paths.append(candidate)
    dynamic_module_dir = sysconfig.get_config_var("DESTSHARED")
    if dynamic_module_dir and dynamic_module_dir not in paths:
        paths.append(dynamic_module_dir)
    for candidate in sys.path:
        if candidate and candidate.endswith(".zip") and candidate not in paths:
            paths.append(candidate)
    return paths


def wrapper_script(package_root: Path, python: str, module: str) -> str:
    """The shell script that runs ``module`` through this file, isolated from the caller's environment.

    The source installer writes it with the Python that runs the installer;
    the Debian package is built with /usr/bin/python3.
    """
    # Imported here, not at the top: the wrappers run this file, and running
    # a module must load nothing it does not need.
    import shlex

    startup = shlex.quote(str(package_root / "loha" / "startup.py"))
    return (
        "#!/bin/sh\n"
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH\n"
        "unset PYTHON PYTHONPATH PYTHONHOME PYTHONUSERBASE PYTHONSTARTUP PYTHONWARNINGS\n"
        f'exec {shlex.quote(python)} -I -S {startup} {module} "$@"\n'
    )


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments or not arguments[0].startswith("loha."):
        raise SystemExit("usage: startup.py loha.<module> [args ...]")

    module_name = arguments.pop(0)
    sys.path[:] = [str(_package_root()), *_stdlib_paths()]
    sys.argv[:] = [module_name, *arguments]
    runpy.run_module(module_name, run_name="__main__", alter_sys=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
