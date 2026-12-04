import os

from .exceptions import PrivilegeError


ROOT_REQUIRED_MESSAGE = "LOHA management commands require root privileges."


def require_root() -> None:
    """Fail closed before a management command can inspect or mutate state."""
    if os.geteuid() != 0:
        raise PrivilegeError(ROOT_REQUIRED_MESSAGE)
