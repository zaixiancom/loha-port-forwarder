"""Runtime and service operations behind the CLI: the results of reload,
start and stop, and handing the desired state to systemd and checking what it
applied.

None of these holds the control lock while systemctl runs: systemd runs the
loader, which takes that lock itself.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import conntrack_revoke
from .config import listen_addresses
from .constants import LOHA_NFT_TABLE_NAME
from .control_tx import (
    inspect_control_plane_status,
    read_desired_state,
    recorded_listen_local_check,
)
from .exceptions import ApplyError, ConnectionsError, ControlLockError, DroppedButUnverifiedError, LohaError
from .i18n import RuntimeI18N, render_localized_message
from .loader import LoaderService
from .locks import control_lock
from .models import (
    UNSYNCED,
    LocalizedMessage,
    Paths,
    RenderedRuleset,
)
from .runtime_binding import listen_local_check_warnings, missing_listen_ips
from .system import SystemAdapter
from .sysctl_readback import verify_managed_sysctl_values
from . import service_manager
from .cli_state import command_system_adapter


def _service_reload(paths: Paths, *, adapter: SystemAdapter) -> None:
    """Reload the active unit; the caller judges the outcome."""

    unit_name = paths.service_unit.name
    service_manager.require_available(adapter)
    active = service_manager.is_active(adapter, unit_name)
    if active is None:
        raise ApplyError.coded("service_state_unknown", unit=unit_name)
    if not active:
        raise ApplyError.coded("service_not_active", unit=unit_name)
    service_manager.run_action(adapter, "reload", unit_name)



def _missing_listen_ips(
    paths: Paths, adapter: SystemAdapter, local_check: Optional[bool]
) -> Tuple[Optional[Tuple[str, ...]], Tuple[LocalizedMessage, ...]]:
    """The saved listen addresses not on this host (None when unreadable), and the warnings about them.

    Read from the saved pair the loader loads, so the warning is about the
    configuration that is or will be in the table, never about defaults.
    ``local_check`` is the loaded table's, from the status query; the
    warnings include the one about a table that cannot check for local
    addresses.
    """

    try:
        with control_lock(paths) as lock:
            config = read_desired_state(lock).config
    except (FileNotFoundError, LohaError):
        # Only a hint: a command that succeeded does not fail over it.
        return None, ()
    missing, warnings = missing_listen_ips(config.as_dict(), adapter, local_check)
    return missing, listen_local_check_warnings(config.as_dict(), local_check) + warnings


def _render_as_loaded(paths: Paths, adapter: SystemAdapter) -> Tuple[RenderedRuleset, Tuple[LocalizedMessage, ...]]:
    """The saved state rendered as the last completed load rendered it, for display, and a note when assumed.

    Showing the rules probes nothing: the C9 probe loads a table. Without a
    record the fixed mode is rendered with its local-address check, and the
    note says the loader's probe decides.
    """
    with control_lock(paths) as lock:
        desired = read_desired_state(lock)
    recorded = recorded_listen_local_check(paths)
    rendered = LoaderService(paths=paths, adapter=adapter).render(
        desired, local_check=True if recorded is None else recorded
    )
    if recorded is not None or listen_addresses(desired.config) is None:
        return rendered, ()
    note = LocalizedMessage(
        "rules.render.local_check_assumed",
        "Note: no completed load is recorded, so these rules are rendered as if this system has C9, the "
        "nftables fib match, for the local-address check; the loader's probe decides what is loaded",
    )
    return rendered, (note,)


def _nft_table_presence(adapter: SystemAdapter) -> bool:
    presence = adapter.nft_table_presence("ip", LOHA_NFT_TABLE_NAME)
    if presence is None:
        raise ApplyError(
            f"unable to determine whether nft table ip {LOHA_NFT_TABLE_NAME} exists"
        )
    return presence




def _service_start_result(
    paths: Paths,
    *,
    adapter: Optional[SystemAdapter] = None,
    runtime: Optional[RuntimeI18N] = None,
) -> dict[str, Any]:
    adapter = adapter or command_system_adapter()
    service_manager.require_available(adapter)
    unit_name = paths.service_unit.name
    was_active = service_manager.is_active(adapter, unit_name)
    if was_active is None:
        raise ApplyError.coded("service_state_unknown", unit=unit_name)
    if not was_active:
        service_manager.run_action(adapter, "start", unit_name)
    service_active = service_manager.is_active(adapter, unit_name)
    if service_active is not True:
        raise ApplyError(f"systemctl start {unit_name} did not produce an active service")
    control_plane = inspect_control_plane_status(paths, adapter=adapter)
    if control_plane.sync_status == UNSYNCED:
        raise ApplyError(
            f"{unit_name} is active but runtime synchronization is not verified"
        )
    changed = not was_active
    missing, warnings = _missing_listen_ips(paths, adapter, control_plane.listen_local_check)
    message = LocalizedMessage(
        "loader.apply.full" if changed else "service.command.already_active",
        "Full ruleset initialized successfully." if changed else "LOHA service is already active.",
    )
    return {
        "message": render_localized_message(message, runtime),
        "changed": changed,
        "service_active": service_active,
        "sync_status": control_plane.sync_status,
        "sync_reason": control_plane.sync_reason,
        "missing_listen_ips": missing,
        "listen_local_check": control_plane.listen_local_check,
        "warnings": warnings,
    }


def _service_stop_result(
    paths: Paths,
    *,
    adapter: Optional[SystemAdapter] = None,
    runtime: Optional[RuntimeI18N] = None,
) -> dict[str, Any]:
    adapter = adapter or command_system_adapter()
    service_manager.require_available(adapter)
    unit_name = paths.service_unit.name
    was_active = service_manager.is_active(adapter, unit_name)
    if was_active is None:
        raise ApplyError.coded("service_state_unknown", unit=unit_name)
    had_live_table = _nft_table_presence(adapter)
    before = inspect_control_plane_status(paths, adapter=adapter)
    service_manager.run_action(adapter, "stop", unit_name)
    service_active = service_manager.is_active(adapter, unit_name)
    if service_active is None:
        raise ApplyError.coded("service_state_unknown_after_stop", unit=unit_name)
    live_table_remains = _nft_table_presence(adapter)
    after = inspect_control_plane_status(paths, adapter=adapter)
    if service_active:
        raise ApplyError(f"systemctl stop {unit_name} completed but the service is still active")
    if live_table_remains:
        raise ApplyError(
            f"systemctl stop {unit_name} did not remove the LOHA nftables table through ExecStop"
        )
    changed = was_active or had_live_table or before != after
    already_stopped = LocalizedMessage(
        "service.command.already_stopped",
        "LOHA service is already stopped.",
    )
    stopped = LocalizedMessage("loader.apply.stop", "LOHA live rules removed successfully.")
    message_spec = stopped if changed else already_stopped
    message = render_localized_message(message_spec, runtime) if runtime is not None else message_spec.render()
    return {
        "message": message,
        "changed": changed,
        "service_active": service_active,
        "sync_status": after.sync_status,
        "sync_reason": after.sync_reason,
    }


def _apply_desired_runtime(
    paths: Paths,
    *,
    adapter: Optional[SystemAdapter] = None,
    runtime: Optional[RuntimeI18N] = None,
) -> str:
    """Delegate complete reconciliation to systemd and assess its result.

    The CLI does not apply sysctl or nft itself.  Installed ExecStart and
    ExecReload invoke ``loha-loader reconcile`` in one process, so this path
    cannot recurse through systemd or maintain a second finalizer.
    """

    adapter = adapter or command_system_adapter()
    with control_lock(paths) as lock:
        read_desired_state(lock)
    _service_reload(paths, adapter=adapter)
    status = inspect_control_plane_status(paths, adapter=adapter)
    if status.sync_status == UNSYNCED:
        service_active = service_manager.is_active(adapter, paths.service_unit.name)
        table_presence = adapter.nft_table_presence("ip", LOHA_NFT_TABLE_NAME)
        sysctl_error = ""
        try:
            with control_lock(paths) as lock:
                desired = read_desired_state(lock)
            verify_managed_sysctl_values(adapter, desired.config)
        except Exception as exc:
            sysctl_error = str(exc) or exc.__class__.__name__
        if service_active is False:
            raise ApplyError.coded("service_not_active", unit=paths.service_unit.name)
        if table_presence is False:
            raise ApplyError(f"LOHA nftables table is missing after {paths.service_unit.name} reconciliation")
        raise ApplyError(
            sysctl_error or f"systemd completed but runtime synchronization is not verified ({status.sync_reason})"
        )
    message = LocalizedMessage("loader.apply.full", "Full ruleset initialized successfully.")
    return render_localized_message(message, runtime)


def _reload_dropping_connections(
    paths: Paths,
    *,
    adapter: SystemAdapter,
    runtime: Optional[RuntimeI18N] = None,
) -> Tuple[str, Dict[str, int]]:
    """Reload, and have the reconcile that runs drop the connections of the mappings it removes.

    systemctl takes no arguments for the loader, so the request is left
    under the control lock for the saved pair, and the outcome is read back
    under it once systemctl returns; the request is removed on every path.
    """

    with control_lock(paths) as lock:
        desired = read_desired_state(lock)
        request_id = conntrack_revoke.request_drop(lock, (desired.config_text, desired.rules_text))
    message = ""
    failure: Optional[ApplyError] = None
    try:
        try:
            message = _apply_desired_runtime(paths, adapter=adapter, runtime=runtime)
        except ApplyError as exc:
            failure = exc
    finally:
        with control_lock(paths) as lock:
            request = conntrack_revoke.take_drop_request(lock, request_id)
    outcome = request.outcome if request is not None and request.state == conntrack_revoke.DONE else None
    if outcome is None:
        # No reconcile finished the request: the reload failed, or the one
        # that claimed it was killed.
        raise failure or ApplyError(
            "the reconcile that took the connection-drop request did not finish, "
            "so connections may not have been dropped; run the command again"
        )
    code = outcome.get("code")
    if code == conntrack_revoke.SUPERSEDED:
        raise ControlLockError(
            "another command changed the configuration after this reload was requested, "
            "so no connections were dropped; run the command again"
        )
    if code is not None:
        raise ConnectionsError(outcome["message"], code=code, details=outcome["details"])
    connections: Dict[str, int] = outcome["connections"]
    if failure is not None:
        raise DroppedButUnverifiedError(
            f"{failure} (the reload dropped {connections['deleted']} connections of "
            f"{connections['revoked_mappings']} removed mappings)",
            details={"connections": connections},
        ) from failure
    return message, connections
