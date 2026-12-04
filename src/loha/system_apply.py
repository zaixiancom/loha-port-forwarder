"""Retryable synchronization of desired tuning files with the kernel."""

import subprocess
from pathlib import Path
from typing import Callable, Iterable

from .control_tx import read_desired_state
from .locks import ControlLock
from .exceptions import ApplyError, CommandTimeoutError, ControlStateError, LohaError, SysctlSyncError
from .input_parsing import is_ascii_digits
from .models import CanonicalConfig, Paths
from .system import SystemAdapter
from .sysctl_readback import read_sysctl_value, verify_managed_sysctl_values
from .system_features import (
    CONNTRACK_COUNT_KEY,
    CONNTRACK_MAX_KEY,
    IP_FORWARD_KEY,
    SYSCTL_FILE_NAMES,
    apply_tuning_files,
    sysctl_key_to_runtime_name,
    sysctl_policy_file_names_for_changed_keys,
    sysctl_policy_target_value,
    system_feature_file_paths,
    system_feature_file_payloads,
    SYSCTL_POLICY_CONFIG_KEYS,
)

SYSCTL_CONFIG_KEYS = SYSCTL_POLICY_CONFIG_KEYS


def enable_kernel_forwarding(adapter: SystemAdapter) -> None:
    """Turn IPv4 forwarding on in the running kernel; it is never persisted."""

    name = sysctl_key_to_runtime_name(IP_FORWARD_KEY)
    result = adapter.run(["sysctl", "-w", f"{name}=1"], check=False)
    if result.returncode:
        raise ApplyError(result.stderr.strip() or result.stdout.strip() or f"unable to set {name}=1")


def verify_conntrack_shrink_safety(adapter: SystemAdapter, config: CanonicalConfig) -> None:
    target_text = sysctl_policy_target_value(config, CONNTRACK_MAX_KEY)
    if target_text is None:
        return
    target = int(target_text)
    current_max = read_sysctl_value(adapter, sysctl_key_to_runtime_name(CONNTRACK_MAX_KEY))
    if not is_ascii_digits(current_max) or int(current_max) <= 0:
        raise ApplyError("current conntrack capacity could not be read before a capacity change")
    if int(current_max) <= target:
        return
    active = read_sysctl_value(adapter, sysctl_key_to_runtime_name(CONNTRACK_COUNT_KEY))
    if not is_ascii_digits(active):
        raise ApplyError("active conntrack flows could not be read before a capacity shrink")
    if int(active) > target:
        raise ApplyError(
            f"active conntrack flows ({active}) exceed the requested target ({target}); refusing capacity shrink"
        )


def _run_sysctl(adapter: SystemAdapter, argv: list[str]) -> None:
    result = adapter.run(argv, check=False)
    if result.returncode:
        raise ApplyError(result.stderr.strip() or result.stdout.strip() or f"{' '.join(argv)} failed")


def _verify_loading_unverified_files(
    paths: Paths,
    config: CanonicalConfig,
    file_names: Iterable[str],
    adapter: SystemAdapter,
    *,
    loaded: tuple[Path, ...],
) -> None:
    """Verify the readback, first loading again any of LOHA's sysctl files not in ``loaded`` if it differs.

    An unchanged file's values can be missing from the kernel: setup writes
    the files before the service starts, an earlier run may have failed
    before applying them, and at boot nf_conntrack can load after
    systemd-sysctl ran, which then skipped its keys.  With nothing left to
    load, the readback error stands.
    """
    try:
        verify_managed_sysctl_values(adapter, config, include_forwarding=False)
        return
    except CommandTimeoutError:
        # A readback that hung says nothing about the values; it fails at once.
        raise
    except ApplyError:
        payloads = system_feature_file_payloads(config)
        targets = system_feature_file_paths(paths)
        unloaded = [
            targets[name]
            for name in file_names
            if name in SYSCTL_FILE_NAMES and payloads[name] and targets[name] not in loaded
        ]
        if not unloaded:
            raise
    for path in unloaded:
        _run_sysctl(adapter, ["sysctl", "-p", str(path)])
    verify_managed_sysctl_values(adapter, config, include_forwarding=False)


def sync_system_features(
    lock: ControlLock,
    config: CanonicalConfig,
    *,
    changed_keys: Iterable[str],
    adapter: SystemAdapter,
    write_text: Callable[[Path, str], None],
    remove_path: Callable[[Path], None],
) -> bool:
    """Write the sysctl files ``changed_keys`` imply and apply them.

    Only what changed reaches the kernel, so other software's runtime values
    are left alone: a written file is loaded by itself, and only removing a
    file reloads the host's whole configuration, which is the one way to hand
    its keys back.  Returns whether that reload ran.  A failure leaves the
    managed values unverified, which the status query reports; the next
    reconcile rewrites every file.
    """
    keys = set(changed_keys)
    if not keys & SYSCTL_CONFIG_KEYS:
        return False
    paths = lock.paths
    desired = read_desired_state(lock)
    if desired.config.as_dict() != config.as_dict():
        raise ControlStateError("stale or inconsistent sysctl synchronization request")
    file_names = sysctl_policy_file_names_for_changed_keys(keys)
    if not file_names:
        return False
    try:
        if not adapter.command_exists("sysctl"):
            raise ApplyError("Missing 'sysctl' command")
        if "conntrack_sysctl" in file_names:
            # Reject unsafe capacity changes before publishing boot policy.
            verify_conntrack_shrink_safety(adapter, config)
        changes = apply_tuning_files(
            paths, config, file_names, adapter=adapter, write_text=write_text, remove_path=remove_path
        )
        if changes.removed_sysctl:
            # Another package's file may set a key this kernel lacks, such as a
            # bridge key while br_netfilter is not loaded.  procps on Debian 12
            # skips those under --system and exits 0 anyway; -e asks for that
            # explicitly, so a sysctl that would otherwise fail on them does not.
            _run_sysctl(adapter, ["sysctl", "-e", "--system"])
            verify_managed_sysctl_values(adapter, config, include_forwarding=False)
        else:
            for path in changes.written_sysctl:
                _run_sysctl(adapter, ["sysctl", "-p", str(path)])
            _verify_loading_unverified_files(
                paths, config, file_names, adapter, loaded=changes.written_sysctl
            )
    # What writing a file or running sysctl can raise; anything else is a bug
    # and is not reported as a failed synchronization.
    except (LohaError, OSError, subprocess.SubprocessError) as exc:
        raise SysctlSyncError(exc) from exc
    return changes.removed_sysctl
