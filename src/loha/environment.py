"""What an entry point takes from the host it runs on."""

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .exceptions import PrivilegeError
from .models import Paths
from .privilege import ROOT_REQUIRED_MESSAGE
from .system import SystemAdapter


@dataclass(frozen=True)
class RuntimeEnvironment:
    """The directory layout, the system adapter, whether the caller is root,
    and where the installer takes the program from.

    An entry point called without one resolves each of them from the host
    itself; a caller that passes one decides them all, so nothing below the
    entry point looks at the host for them again.
    """

    paths: Paths
    adapter: SystemAdapter
    is_root: bool
    # The release tree the installer copies the program from: src/loha and
    # locales below it. None means the tree this package itself runs from.
    # Only code that builds the environment can set it; no option,
    # environment variable or configuration file does.
    install_source_root: Optional[Path] = None

    def require_root(self) -> None:
        """Fail closed before a management command can inspect or mutate state."""
        if not self.is_root:
            raise PrivilegeError(ROOT_REQUIRED_MESSAGE)

