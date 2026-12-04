"""Every service-manager operation LOHA performs.

systemd is the only implementation.  Callers ask for a service operation and
never run ``systemctl`` themselves, so supporting another init system means
replacing this module instead of five call sites.
"""

from __future__ import annotations

import subprocess
from typing import Optional

from .exceptions import ApplyError
from .models import Paths
from .system import COMMAND_ERRORS, UNBOUNDED, SystemAdapter

COMMAND = "systemctl"
_ACTIONS = frozenset({"start", "stop", "reload", "reload-or-restart", "enable", "disable", "daemon-reload"})
# The actions that make systemd run the loader; systemctl waits for it.
_LOADER_ACTIONS = frozenset({"start", "stop", "reload", "reload-or-restart"})


def unit_text(paths: Paths) -> str:
    """The loha.service definition; identical on every host with this layout.

    Host-specific ordering lives in the drop-in (``host_dropin_text``).  The
    unit is never restarted: the loader loads the whole table whether or not
    the listen addresses are up yet, so a failure is not one that waiting
    fixes, and it stays failed instead of looping.

    Every command the loader runs has its own limit, but a loader stuck
    elsewhere, such as on a hung filesystem, would keep ``systemctl start`` and
    ``reload``, and the command waiting for them, waiting forever: a oneshot
    unit has no start limit unless it sets one, and systemd applies it to
    reloads too.  30 minutes exceeds the sum of those limits on either of a
    run's two paths, with up to ten managed interfaces: one that nft accepts,
    with its second sysctl readback and three rounds of dropping connections,
    about 1,790 seconds, just under the limit; and one that nft refuses,
    followed by the capability diagnosis, about 1,600 seconds.  A normal run takes seconds.  The sum has
    no strict bound, since it grows with the interfaces and with the replies
    of a large connection table.  A stop waits once for the control lock and
    runs three commands, about 60 seconds, and a second more to reap one that
    is killed; its limit is fixed here so that a host's own default does not
    change it.
    """

    return "\n".join(
        [
            "[Unit]",
            "Description=LOHA Port Forwarder (nftables engine)",
            "After=network.target",
            "",
            "[Service]",
            "Type=oneshot",
            "RuntimeDirectory=loha",
            "RuntimeDirectoryMode=0700",
            "RuntimeDirectoryPreserve=yes",
            f"ExecStart={paths.loader_wrapper} reconcile",
            f"ExecReload={paths.loader_wrapper} reconcile",
            f"ExecStop={paths.loader_wrapper} stop",
            "RemainAfterExit=yes",
            "TimeoutStartSec=30min",
            "TimeoutStopSec=90s",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def host_dropin_text(upstream_target: str) -> str:
    """Drop-in for this host: start after the detected upstream firewall target."""

    return (
        "# Written by the LOHA installer for this host; uninstall removes it.\n"
        f"[Unit]\nAfter={upstream_target}\n"
    )


def _failure_detail(result: subprocess.CompletedProcess[str], fallback: str) -> str:
    return result.stderr.strip() or result.stdout.strip() or fallback


def available(adapter: SystemAdapter) -> bool:
    return adapter.command_exists(COMMAND)


def require_available(adapter: SystemAdapter) -> None:
    if not available(adapter):
        raise ApplyError(f"Missing '{COMMAND}' command")


def run_action(adapter: SystemAdapter, action: str, unit: str = "") -> None:
    """Run one service action; failures raise ApplyError with systemd's message.

    start, stop, reload and reload-or-restart make systemd run the loader,
    which takes the control lock itself, so callers must not hold that lock
    across them or the two processes wait on each other.  daemon-reload,
    enable and disable without --now, and the queries below never run the
    loader and may be called under the lock.  systemctl waits for the job, so
    the loader has exited and released the lock by the time these calls
    return.  The unit's TimeoutStartSec and TimeoutStopSec limit that wait, so
    it has no limit of its own here.
    """

    if action not in _ACTIONS:
        raise ValueError(f"unsupported service action: {action}")
    require_available(adapter)
    timeout = UNBOUNDED if action in _LOADER_ACTIONS else None
    result = adapter.run([COMMAND, action, *([unit] if unit else [])], check=False, timeout_seconds=timeout)
    if result.returncode != 0:
        raise ApplyError(_failure_detail(result, f"{COMMAND} {action} failed"))


def is_active(adapter: SystemAdapter, unit: str, *, timeout_seconds: Optional[float] = None) -> Optional[bool]:
    """True or False only for systemd's documented answers; None when unknown.

    Errors from the adapter (including timeouts) propagate to the caller, which
    decides how to report an unanswered probe.
    """

    result = adapter.run([COMMAND, "is-active", "--quiet", unit], check=False, timeout_seconds=timeout_seconds)
    return True if result.returncode == 0 else False if result.returncode == 3 else None


def is_enabled(adapter: SystemAdapter, unit: str, *, timeout_seconds: Optional[float] = None) -> Optional[bool]:
    result = adapter.run([COMMAND, "is-enabled", unit], check=False, timeout_seconds=timeout_seconds)
    return True if result.returncode == 0 else False if result.returncode == 1 else None


def unit_loaded(adapter: SystemAdapter, unit: str) -> Optional[bool]:
    """Return presence only for a single recognized LoadState value."""

    if not available(adapter):
        return None
    try:
        result = adapter.run([COMMAND, "show", "--property=LoadState", "--value", unit], check=False)
    except Exception:
        return None
    if result.returncode != 0:
        return None
    states = result.stdout.splitlines()
    if len(states) != 1:
        return None
    if states[0] == "not-found":
        return False
    if states[0] in {"loaded", "masked"}:
        return True
    return None


def active_or_enabled(adapter: SystemAdapter, unit: str) -> Optional[bool]:
    """Whether another unit (e.g. a firewall) is active or enabled; None when unknown."""

    if not available(adapter):
        return None
    for probe in ("is-active", "is-enabled"):
        try:
            result = adapter.run([COMMAND, probe, "--quiet", unit], check=False)
        except Exception:
            return None
        if result.returncode == 0:
            return True
        if probe == "is-active" and result.returncode == 3:
            continue
        if probe == "is-enabled" and result.returncode in {1, 2, 3}:
            continue
        if result.returncode == 4 and unit_loaded(adapter, unit) is False:
            return False
        return None
    return False


def unit_files_listable(adapter: SystemAdapter) -> bool:
    return adapter.run([COMMAND, "list-unit-files"], check=False).returncode == 0


def _unit_missing(detail: str) -> bool:
    normalized = detail.casefold()
    return "unit" in normalized and any(
        marker in normalized for marker in ("not loaded", "does not exist", "not found")
    )


def cleanup_action(adapter: SystemAdapter, action: str, unit: str) -> Optional[str]:
    """Run stop or disable for uninstall; return error text, or None on success.

    An already-absent unit counts as success.  Whether a stopped service stays
    stopped is the uninstaller's to check, under the control lock.
    """

    if action not in {"stop", "disable"}:
        raise ValueError(f"unsupported cleanup action: {action}")
    command_text = f"{COMMAND} {action} {unit}"
    try:
        timeout = UNBOUNDED if action in _LOADER_ACTIONS else None
        result = adapter.run([COMMAND, action, unit], check=False, timeout_seconds=timeout)
    except Exception as exc:
        return f"{command_text}: {exc}"
    if result.returncode != 0:
        detail = _failure_detail(result, "command failed")
        return None if _unit_missing(detail) else f"{command_text}: {detail}"
    return None


def reload_definitions(adapter: SystemAdapter, *, unit: str = "", unit_removed: bool = True) -> Optional[str]:
    """Reload unit definitions; with unit, verify what systemd then reports for it.

    A unit whose file was removed must no longer be loaded.  A unit whose file
    stays, until its package removes it, must be stopped and disabled.
    Returns error text, or None on success.
    """

    if not available(adapter):
        return f"Missing '{COMMAND}' command"
    try:
        result = adapter.run([COMMAND, "daemon-reload"], check=False)
    except Exception as exc:
        return f"{COMMAND} daemon-reload: {exc}"
    if result.returncode != 0:
        return f"{COMMAND} daemon-reload: {_failure_detail(result, 'command failed')}"
    if not unit:
        return None
    if not unit_removed:
        return _stopped_and_disabled(adapter, unit)
    try:
        result = adapter.run([COMMAND, "show", "--property=LoadState", "--value", unit], check=False)
    except Exception as exc:
        return f"{COMMAND} show {unit}: {exc}"
    if result.returncode != 0:
        return f"{COMMAND} show {unit}: {_failure_detail(result, 'load state probe failed')}"
    state = result.stdout.strip()
    if state != "not-found":
        return f"systemd manager still reports {unit} as {state or 'unknown'} after daemon-reload"
    return None


def _stopped_and_disabled(adapter: SystemAdapter, unit: str) -> Optional[str]:
    try:
        active, enabled = is_active(adapter, unit), is_enabled(adapter, unit)
    except COMMAND_ERRORS as exc:
        return f"cannot confirm that {unit} is stopped and disabled: {exc}"
    if active is not False:
        return f"systemd manager reports {unit} as {'active' if active else 'in an unknown state'} after daemon-reload"
    if enabled is not False:
        return f"systemd manager reports {unit} as {'enabled' if enabled else 'in an unknown enablement state'} after daemon-reload"
    return None
