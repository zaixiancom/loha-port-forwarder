import sys

from .version import __version__


if sys.version_info < (3, 11):  # pragma: no cover - the supported test matrix is 3.11+
    raise RuntimeError("LOHA requires Python 3.11 or newer")

__all__ = ["__version__"]
