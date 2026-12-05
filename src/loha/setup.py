"""First-time configuration and reconfiguration, shared by every way LOHA is installed.

The installer deploys the program files and leaves configuring the host to
this module: the saved configuration, the kernel tuning files, the drop-in
and starting the service, after asking the questions in
``loha.setup_prompts``.
"""

import argparse
import socket
from functools import partial
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Sequence, Tuple, Union

from .cli_state import command_system_adapter
from .locks import ControlLock, control_lock
from .config import listen_addresses, render_canonical_text
from .control_tx import (
    commit_desired_state,
    inspect_control_plane_status_held,
    recorded_listen_local_check,
    saved_texts,
)
from .exceptions import (
    RULES_ERROR_TEXT,
    ApplyError,
    ControlStateError,
    LohaError,
    RulesError,
)
from .history import capture_snapshot_if_enabled
from .i18n import (
    RuntimeI18N,
    configured_locale,
    error_text,
    render_localized_message,
    resolve_locale_directory,
    runtime_translate as _t,
)
from .models import (
    SYNCED,
    CanonicalConfig,
    InstallStepResult,
    LocalizedMessage,
    Paths,
    RulesFile,
)
from .rules import check_listen_addresses, parse_rules_text, render_rules_text
from .secure_fs import (
    ensure_private_directory,
    ensure_shared_directory,
    read_private_text,
    remove_path,
    remove_shared_file,
    with_marker,
    write_private_text_atomic,
    write_shared_text_atomic,
)
from .system import COMMAND_ERRORS, SystemAdapter
from . import service_manager
from .system_apply import SYSCTL_CONFIG_KEYS, sync_system_features
from .system_features import apply_tuning_files, system_feature_file_paths
from .setup_prompts import (
    cancelled_text,
    catalog_i18n,
    prepare_interactive_stdin,
    read_config_option,
    setup_i18n,
    choose_initial_config,
    confirm_summary,
    resolve_config,
    run_prechecks,
)


_LISTEN_IPS_CONFLICT = (
    "LISTEN_IPS does not fit the saved rules.conf: {error}. Choose other listen addresses, "
    "or first change that rule with `loha port`."
)

UPSTREAM_FIREWALL_UNITS = (
    "firewalld.service",
    "ufw.service",
    "nftables.service",
    "netfilter-persistent.service",
    "iptables.service",
    "ip6tables.service",
)


def write_or_show_shared_file(
    path: Path,
    text: str,
    *,
    dry_run: bool,
    i18n: RuntimeI18N,
    owner: int,
    mode: int = 0o644,
) -> None:
    if dry_run:
        print(_t(i18n, "install.dry_run.write", "[dry-run] write {path}", path=path))
        print(text.rstrip())
        return
    write_shared_text_atomic(path, text, owner=owner, mode=mode)


def remove_or_show_path(path: Path, *, dry_run: bool, owner: int, i18n: RuntimeI18N) -> None:
    if dry_run:
        print(_t(i18n, "install.dry_run.remove", "[dry-run] remove {path}", path=path))
        return
    remove_path(path, owner=owner)


def remove_or_show_shared_file(
    path: Path,
    *,
    dry_run: bool,
    owner: int,
    i18n: RuntimeI18N,
) -> None:
    if dry_run:
        remove_or_show_path(path, dry_run=True, i18n=i18n, owner=owner)
        return
    remove_shared_file(path, owner=owner)


def ensure_or_show_directory(
    path: Path,
    *,
    dry_run: bool,
    i18n: RuntimeI18N,
    owner: int,
    mode: int = 0o755,
    tighten: bool = True,
) -> None:
    if dry_run:
        print(_t(i18n, "install.dry_run.mkdir", "[dry-run] mkdir -p {path}", path=path))
        return
    if mode == 0o700 and tighten:
        ensure_private_directory(path, owner=owner)
        return
    ensure_shared_directory(path, owner=owner, mode=mode, tighten=tighten)


def _touch_private_file(path: Path, *, dry_run: bool, owner: int, i18n: RuntimeI18N) -> None:
    if dry_run:
        print(_t(i18n, "install.dry_run.touch", "[dry-run] touch {path}", path=path))
        return
    if not path.exists():
        write_private_text_atomic(path, "", owner=owner)


def step_ok() -> InstallStepResult:
    return InstallStepResult(ok=True)


def step_error(key: str, default: str, **values: object) -> InstallStepResult:
    return InstallStepResult(ok=False, error=LocalizedMessage(key, default, values=values))


def print_error(i18n: RuntimeI18N, message: LocalizedMessage) -> None:
    print(_t(i18n, "common.error", "ERROR: {message}", message=render_localized_message(message, i18n)))


def _pve_nftables_backend_enabled(adapter: SystemAdapter, host_fw_path: Path) -> bool:
    if not adapter.path_exists(host_fw_path):
        return False
    in_options = False
    for raw_line in adapter.read_text(host_fw_path).splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line == "[OPTIONS]":
            in_options = True
            continue
        if line.startswith("[") and line.endswith("]"):
            in_options = False
            continue
        if in_options and line == "nftables: 1":
            return True
    return False


def detect_upstream_firewall_target(
    adapter: SystemAdapter,
    *,
    pve_nodes_dir: Path = Path("/etc/pve/nodes"),
) -> str:
    node_name = socket.gethostname().split(".", 1)[0]
    is_pve_host = adapter.command_exists("pveversion") or adapter.is_directory(pve_nodes_dir)
    if is_pve_host:
        host_fw_path = pve_nodes_dir / node_name / "host.fw"
        if _pve_nftables_backend_enabled(adapter, host_fw_path):
            pve_unit = "proxmox-firewall.service"
        else:
            pve_unit = "pve-firewall.service"
        state = service_manager.unit_loaded(adapter, pve_unit)
        if state is None:
            raise ApplyError(f"unable to determine whether {pve_unit} exists")
        if state:
            return pve_unit

    # A running or enabled firewall first, then any that is installed.
    for query, wording in (
        (service_manager.active_or_enabled, "is active or enabled"),
        (service_manager.unit_loaded, "exists"),
    ):
        for unit in UPSTREAM_FIREWALL_UNITS:
            state = query(adapter, unit)
            if state is None:
                raise ApplyError(f"unable to determine whether {unit} {wording}")
            if state:
                return unit
    return "network.target"


def _write_tuning_files(
    paths: Paths,
    config: CanonicalConfig,
    adapter: SystemAdapter,
    *,
    lock: Optional[ControlLock],
    i18n: RuntimeI18N,
) -> InstallStepResult:
    """Apply the tuning files the way a reconcile does, so the loader then finds them in place.

    Without the lock this is a dry run, which only shows what it would do.
    """

    if lock is None:
        changes = apply_tuning_files(
            paths,
            config,
            system_feature_file_paths(paths),
            adapter=adapter,
            write_text=lambda path, text: write_or_show_shared_file(
                path, text, dry_run=True, i18n=i18n, owner=paths.owner_uid
            ),
            remove_path=lambda path: remove_or_show_shared_file(path, dry_run=True, i18n=i18n, owner=paths.owner_uid),
        )
        if changes.removed_sysctl:
            print(_t(i18n, "install.dry_run.sysctl", "[dry-run] sysctl -e --system"))
        else:
            for path in changes.written_sysctl:
                print(_t(i18n, "install.dry_run.sysctl_file", "[dry-run] sysctl -p {path}", path=path))
        return step_ok()
    try:
        sync_system_features(
            lock,
            config,
            changed_keys=SYSCTL_CONFIG_KEYS,
            adapter=adapter,
            write_text=partial(write_shared_text_atomic, owner=paths.owner_uid),
            remove_path=partial(remove_shared_file, owner=paths.owner_uid),
        )
    except (LohaError, OSError) as exc:
        # The synchronization wraps what failed in a message for the loha
        # command; setup reports the failure itself, translated when it can be.
        return step_error(
            "setup.system_features.apply_failed",
            "Failed to apply the kernel tuning: {error}",
            error=error_text(i18n, exc.__cause__ or exc),
        )
    return step_ok()


def _start_service(
    paths: Paths,
    adapter: SystemAdapter,
    *,
    dry_run: bool,
    i18n: RuntimeI18N,
) -> InstallStepResult:
    unit_name = paths.service_unit.name
    if dry_run:
        print(_t(i18n, "install.dry_run.daemon_reload", "[dry-run] systemctl daemon-reload"))
        print(_t(i18n, "install.dry_run.enable", "[dry-run] systemctl enable {unit}", unit=unit_name))
        print(_t(i18n, "install.dry_run.reload_or_restart", "[dry-run] systemctl reload-or-restart {unit}", unit=unit_name))
        return step_ok()
    if not service_manager.available(adapter):
        return step_error(
            "setup.service.systemctl_missing",
            "Cannot start loha.service because `systemctl` is unavailable.",
        )
    # A restart runs ExecStop, which deletes the table, and then ExecStart: in
    # between, forwarding stays on without LOHA's protection, and a failed
    # start leaves it so.  The unit has ExecReload, so systemd turns
    # reload-or-restart into a reload of a running service, one nftables
    # transaction that replaces the table, and into a start of one that is
    # not; it falls back to a restart only for a unit that cannot reload.
    # systemd chooses within one job, so no other command can stop the
    # service between a state query and the action, as it could if LOHA
    # queried the state first and picked the action itself.
    for action, unit in (("daemon-reload", ""), ("enable", unit_name), ("reload-or-restart", unit_name)):
        try:
            service_manager.run_action(adapter, action, unit)
        except COMMAND_ERRORS as exc:
            command = "systemctl " + action + (f" {unit}" if unit else "")
            return step_error(
                "setup.service.action_failed",
                "Starting the service failed during `{command}`: {error}",
                command=command,
                error=str(exc),
            )
    try:
        enabled = service_manager.is_enabled(adapter, unit_name)
        active = service_manager.is_active(adapter, unit_name)
    except COMMAND_ERRORS as exc:
        return _verify_failed(str(exc))
    if enabled is not True or active is not True:
        return _verify_failed(f"{unit_name} is not enabled and active")
    return step_ok()


def _already_saved(paths: Paths, config_text: str, rules_text: str) -> bool:
    try:
        return (
            read_private_text(paths.loha_conf) == config_text
            and read_private_text(paths.rules_conf) == rules_text
        )
    except OSError:
        return False


def _capture_snapshot_before_setup(
    lock: Optional[ControlLock],
    *,
    config_text: str,
    rules_text: str,
) -> InstallStepResult:
    # A rerun after a failed install finds the target already written; a
    # snapshot of it would only duplicate what the install is about to commit.
    if lock is None or _already_saved(lock.paths, config_text, rules_text):
        return step_ok()
    try:
        capture_snapshot_if_enabled(lock, source="setup", reason="setup-apply")
    except (LohaError, OSError) as exc:
        return step_error(
            "setup.history.write_failed",
            "Saving the configuration or its snapshot failed: {error}",
            error=str(exc),
        )
    return step_ok()


def _changed_since_plan() -> InstallStepResult:
    return step_error(
        "setup.changed_since_plan",
        "Another command changed loha.conf or rules.conf while this command was running, so nothing was "
        "configured. Run this command again.",
    )


def _save_desired_state(
    lock: ControlLock, config_text: str, rules_text: str, *, expected_texts: Tuple[str, str]
) -> InstallStepResult:
    try:
        commit_desired_state(
            lock,
            config_text=config_text,
            rules_text=rules_text,
            source="setup",
            reason="setup-apply",
            capture_history=False,
            expected_texts=expected_texts,
        )
    except ControlStateError:
        # Under expected_texts, raised only for a pair that changed since the plan.
        return _changed_since_plan()
    except (LohaError, OSError) as exc:
        return step_error(
            "setup.history.write_failed",
            "Saving the configuration or its snapshot failed: {error}",
            error=str(exc),
        )
    return step_ok()


def _changed_meanwhile(lock: ControlLock, installed_texts: Tuple[str, str]) -> Optional[str]:
    """Why the setup cannot report success: another command acted while it started the service."""

    if not lock.paths.service_unit.exists():
        return "LOHA was uninstalled meanwhile; install it again"
    if saved_texts(lock) != installed_texts:
        return "the configuration changed meanwhile; run 'loha reload', then 'loha doctor'"
    return None


def _confirm_service_runs_saved_state(lock: ControlLock, adapter: SystemAdapter) -> InstallStepResult:
    """Refuse to report success unless the host runs what this install set up.

    The queries never run the loader.  Called after ``_changed_meanwhile``.
    """

    unit_name = lock.paths.service_unit.name
    status = inspect_control_plane_status_held(lock, adapter=adapter)
    # Synced includes the service being active.  A status query that failed,
    # by a timeout too, decides alone: nothing more is run.
    try:
        if status.sync_status == SYNCED and service_manager.is_enabled(adapter, unit_name) is True:
            return step_ok()
    except COMMAND_ERRORS as exc:
        return _verify_failed(str(exc))
    return _verify_failed(
        f"{unit_name} is not running the installed configuration "
        f"(sync status {status.sync_status}, reason {status.sync_reason or 'none'}); "
        "run 'loha start', then 'loha doctor'"
    )


def _verify_failed(detail: str) -> InstallStepResult:
    return step_error(
        "setup.service.verify_failed",
        "The check after starting the service failed: {error}",
        error=detail,
    )


@dataclass(frozen=True)
class SetupPlan:
    """What the administrator confirmed, where the service starts in the boot order, and what it was planned on.

    ``expected_texts`` is the saved loha.conf and rules.conf as the plan read
    them; the configuration is saved only while they still hold exactly that.
    """

    config: CanonicalConfig
    upstream_target: str
    expected_texts: Tuple[str, str]
    rules: RulesFile


def _listen_addresses_error(config: CanonicalConfig, rules: RulesFile, i18n: RuntimeI18N) -> Optional[str]:
    """Why the saved rules cannot be kept with this configuration's LISTEN_IPS, or None when they can."""
    try:
        check_listen_addresses(rules, listen_addresses(config))
    except RulesError as exc:
        return _t(i18n, f"rules.error.{exc.code}", RULES_ERROR_TEXT[exc.code], **exc.fields)
    return None


def plan_setup(
    paths: Paths,
    adapter: SystemAdapter,
    i18n: RuntimeI18N,
    *,
    non_interactive: bool,
    dry_run: bool,
    is_root: bool,
    config_option: Optional[Mapping[str, str]],
    assets: Sequence[Tuple[str, Path]],
    installing: bool,
) -> Union[SetupPlan, int]:
    """Run the prechecks and ask every question; return the plan, or the exit status to stop with.

    Nothing here writes to the host, so stopping at any point, a cancelled
    summary included, leaves it as it was.  ``assets`` are the source files
    the installer copies; ``loha setup`` checks none.
    """

    if not run_prechecks(
        adapter,
        paths=paths,
        i18n=i18n,
        non_interactive=non_interactive,
        dry_run=dry_run,
        assets=assets,
        installing=installing,
        is_root=is_root,
    ):
        return 1
    # Read without the lock, which a dry run must not create.  A pair caught
    # between the two renames of another command's save only makes the save
    # below refuse this plan as changed meanwhile.
    expected_texts = (read_private_text(paths.loha_conf), read_private_text(paths.rules_conf))
    rules = parse_rules_text(expected_texts[1]) if expected_texts[1] else RulesFile()
    initial = choose_initial_config(
        paths,
        non_interactive=non_interactive,
        adapter=adapter,
        i18n=i18n,
        config_option=config_option,
    )
    stage = "network"
    while True:
        try:
            config, advanced_checked, persist_notices = resolve_config(
                non_interactive=non_interactive,
                adapter=adapter,
                i18n=i18n,
                initial=initial,
                initial_stage=stage,
                probe_dynamic=not dry_run,
                local_check=recorded_listen_local_check(paths),
            )
        except KeyboardInterrupt:
            print(cancelled_text(i18n, installing=installing))
            return 130
        # Checked before the summary, so a dry run reports it too; saving
        # checks the pair again.
        listen_error = _listen_addresses_error(config, rules, i18n)
        if listen_error is not None:
            print_error(
                i18n, LocalizedMessage("setup.listen_ips_conflict", _LISTEN_IPS_CONFLICT, values={"error": listen_error})
            )
            if non_interactive:
                return 1
            initial = config
            stage = "network"
            continue
        if non_interactive:
            break
        action = confirm_summary(
            config,
            i18n,
            rules=rules,
            advanced_checked=advanced_checked,
            persist_notices=persist_notices,
            installing=installing,
        )
        if action == "confirm":
            break
        if action == "cancel":
            print(cancelled_text(i18n, installing=installing))
            return 130
        initial = config
        stage = action
    # A read-only systemctl query; it never runs the loader.  Done here, so a
    # host it cannot read fails before anything is written.
    upstream_target = detect_upstream_firewall_target(adapter)
    print(_t(i18n, "setup.upstream_fw", "Detected upstream firewall target: {target}", target=upstream_target))
    return SetupPlan(config=config, upstream_target=upstream_target, expected_texts=expected_texts, rules=rules)


def _write_setup_files(
    paths: Paths, adapter: SystemAdapter, plan: SetupPlan, *, lock: Optional[ControlLock], i18n: RuntimeI18N
) -> Tuple[InstallStepResult, Tuple[str, str]]:
    """Save the configuration, write the tuning files and the drop-in; return the saved pair too.

    Without the lock this is a dry run, which writes nothing.
    """

    dry_run = lock is None
    if not dry_run and not paths.service_unit.exists():
        # The installer deploys the unit before it calls this, so an
        # uninstall ran in between; writing now would leave tuning files and a
        # drop-in on a host without LOHA.
        return (
            step_error(
                "setup.not_installed",
                "LOHA is not installed ({unit} is missing), so nothing was configured.",
                unit=paths.service_unit,
            ),
            ("", ""),
        )
    if lock is not None and saved_texts(lock) != plan.expected_texts:
        # Checked before the snapshot and the directories, so a refused plan
        # leaves nothing behind; the save checks it again as it commits.
        return _changed_since_plan(), ("", "")
    texts = (render_canonical_text(plan.config), render_rules_text(plan.rules))
    result = _capture_snapshot_before_setup(lock, config_text=texts[0], rules_text=texts[1])
    if not result.ok:
        return result, ("", "")
    try:
        for directory in (paths.etc_dir, paths.history_dir):
            ensure_or_show_directory(directory, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid, mode=0o700)
        # Shared with the host: create a missing one without changing an
        # existing directory's permissions.
        for directory in (paths.forwarding_sysctl.parent, paths.conntrack_modprobe.parent, paths.service_dropin.parent):
            ensure_or_show_directory(directory, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid, tighten=False)
        _touch_private_file(paths.rules_conf, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid)
    except OSError as exc:
        return step_error(
            "setup.files_failed", "Failed to write the configuration files: {error}", error=error_text(i18n, exc)
        ), ("", "")
    if lock is not None:
        result = _save_desired_state(lock, *texts, expected_texts=plan.expected_texts)
        if not result.ok:
            return result, ("", "")
    result = _write_tuning_files(paths, plan.config, adapter, lock=lock, i18n=i18n)
    if not result.ok:
        return result, ("", "")
    try:
        write_or_show_shared_file(
            paths.service_dropin,
            with_marker(service_manager.host_dropin_text(plan.upstream_target)),
            dry_run=dry_run,
            i18n=i18n,
            owner=paths.owner_uid,
        )
    except OSError as exc:
        return step_error(
            "setup.files_failed", "Failed to write the configuration files: {error}", error=error_text(i18n, exc)
        ), ("", "")
    return step_ok(), texts


def apply_setup(
    paths: Paths, adapter: SystemAdapter, i18n: RuntimeI18N, plan: SetupPlan, *, dry_run: bool
) -> InstallStepResult:
    """Write the configuration, start the service and confirm it runs what was written.

    One lock covers every file written here, shared ones included.  It is
    released before systemctl starts the service, because the loader takes
    it itself.  A dry run writes nothing, not even the lock.  On failure the
    caller reports how to finish: by running the same command again.
    """

    if dry_run:
        result, written = _write_setup_files(paths, adapter, plan, lock=None, i18n=i18n)
    else:
        with control_lock(paths) as lock:
            result, written = _write_setup_files(paths, adapter, plan, lock=lock, i18n=i18n)
    if not result.ok:
        return result
    result = _start_service(paths, adapter, dry_run=dry_run, i18n=i18n)
    if dry_run:
        return result
    # Success is reported only after seeing, under this lock, that no other
    # command acted since the first one (the unit is still there and the
    # saved files are still the ones written above), the unit enabled, and
    # the status query judging the runtime synced with those files; nothing
    # can change that before the lock is released.
    with control_lock(paths) as lock:
        interrupted = _changed_meanwhile(lock, written)
        if interrupted is not None:
            # The state on disk is the other command's outcome.
            return _verify_failed(interrupted)
        if result.ok:
            result = _confirm_service_runs_saved_state(lock, adapter)
    return result


def cmd_setup(args: argparse.Namespace, paths: Paths) -> int:
    """``loha setup``: configure LOHA on a host where it is installed, and start it."""

    # loha refuses every command but version and help to anyone but root.
    is_root = True
    adapter = command_system_adapter()
    prepare_interactive_stdin(
        non_interactive=args.non_interactive,
        runtime=catalog_i18n(
            resolve_locale_directory(paths), requested_locale=configured_locale(paths.loha_conf)
        ),
    )
    # Read before anything is written, so a refused --config leaves the host unchanged.
    config_option = read_config_option(args.config, owner=paths.owner_uid) if args.config is not None else None
    i18n = setup_i18n(paths, non_interactive=args.non_interactive, config_option=config_option)
    planned = plan_setup(
        paths,
        adapter,
        i18n,
        non_interactive=args.non_interactive,
        dry_run=args.dry_run,
        is_root=is_root,
        config_option=config_option,
        assets=(),
        installing=False,
    )
    if not isinstance(planned, SetupPlan):
        return planned
    try:
        result = apply_setup(paths, adapter, i18n, planned, dry_run=args.dry_run)
    except (Exception, KeyboardInterrupt):
        _print_setup_incomplete(i18n)
        raise
    if not result.ok:
        print_error(i18n, result.failure_message())
        # Without the unit, LOHA is not installed (or was uninstalled
        # meanwhile), and running setup again cannot help; the error says
        # to install it.
        if paths.service_unit.exists():
            _print_setup_incomplete(i18n)
        return 1
    if args.dry_run:
        print(_t(i18n, "install.dry_run.notice", "[dry-run] filesystem changes were not applied"))
        return 0
    print(_t(i18n, "setup.completed", "LOHA is configured and running."))
    return 0


def _print_setup_incomplete(i18n: RuntimeI18N) -> None:
    print(_t(i18n, "setup.incomplete", "Setup did not complete. Run `loha setup` again to finish it."))
