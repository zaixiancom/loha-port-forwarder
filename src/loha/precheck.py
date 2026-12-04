import platform
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from .capability import local_check_available, probe_capabilities, unverified_versions
from .models import PrecheckResult
from .runtime_binding import C9_REMEDY
from .system import SystemAdapter
from . import service_manager


REQUIRED_COMMANDS = ("python3", "ip", "nft", "sysctl")
REQUIRED_ASSETS = (
    "src/loha/install.py",
    "src/loha/cli.py",
    "src/loha/loader.py",
    "src/loha/nft_semantics.py",
    "src/loha/nft_transaction.py",
    "locales/en_US.toml",
    "locales/zh_CN.toml",
)
# The interpreter's version is the capability itself.
PYTHON_MIN_VERSION = (3, 11)


def _result(level: str, key: str, default_message: str, **values: str) -> PrecheckResult:
    return PrecheckResult(level=level, message_key=key, default_message=default_message, values=dict(values))


def count_level(results: Sequence[PrecheckResult], level: str) -> int:
    return sum(1 for result in results if result.level == level)


def has_failures(results: Sequence[PrecheckResult]) -> bool:
    return count_level(results, "fail") > 0


def run_install_prechecks(
    adapter: SystemAdapter,
    *,
    repo_root: Path,
    asset_paths: Optional[Sequence[Tuple[str, Path]]] = None,
    is_root: bool,
    kernel_release: Optional[str] = None,
    dry_run: bool = False,
    other_install: Sequence[Path] = (),
) -> List[PrecheckResult]:
    results: List[PrecheckResult] = []
    missing_required_dependency = False

    results.append(
        _result(
            "pass" if is_root else "fail",
            "install.precheck.root_ok" if is_root else "install.precheck.root_fail",
            "Running as root" if is_root else "Installer must run as root",
        )
    )

    python_version = platform.python_version()
    if sys.version_info >= PYTHON_MIN_VERSION:
        results.append(
            _result(
                "pass",
                "install.precheck.python_ok",
                "Python: {version} meets >= 3.11",
                version=python_version,
            )
        )
    else:
        results.append(
            _result(
                "fail",
                "install.precheck.python_low",
                "Python: {version} is below 3.11",
                version=python_version or "unknown",
            )
        )

    # The service manager reports its own availability.
    for name, found in (
        *((name, adapter.command_exists(name)) for name in REQUIRED_COMMANDS),
        (service_manager.COMMAND, service_manager.available(adapter)),
    ):
        level = "pass" if found else "fail"
        if level == "fail":
            missing_required_dependency = True
        results.append(
            _result(
                level,
                "install.precheck.dep_ok" if level == "pass" else "install.precheck.dep_missing",
                "Dependency: {name} found" if level == "pass" else "Dependency: {name} missing",
                name=name,
            )
        )

    checked_assets = (
        tuple((relative_path, repo_root / relative_path) for relative_path in REQUIRED_ASSETS)
        if asset_paths is None
        else asset_paths
    )
    for relative_path, path in checked_assets:
        level = "pass" if path.exists() else "fail"
        results.append(
            _result(
                level,
                "install.precheck.asset_ok" if level == "pass" else "install.precheck.asset_missing",
                "Asset: {path} found" if level == "pass" else "Asset: {path} missing",
                path=relative_path,
            )
        )

    # Two installs would each own a loha.service unit, and the one in
    # /etc/systemd/system would hide the other's.
    for path in other_install:
        if path.exists() or path.is_symlink():
            results.append(
                _result(
                    "fail",
                    "install.precheck.other_install",
                    "Another LOHA install is present: {path} exists. If the Debian package is installed, "
                    "remove it with `apt remove loha-port-forwarder` first; /etc/loha is kept for this install to reuse",
                    path=str(path),
                )
            )

    # The probe decides, not version strings. Dry runs
    # load nothing, not even a temporary table.
    if not missing_required_dependency and not dry_run:
        # Before any config exists: the default, fixed, listen mode, with the
        # local-address check where the system has C9, as the loader loads it.
        local_check = local_check_available(adapter)
        probe = probe_capabilities(adapter, tcpmss=False, dynamic=False, local_check=local_check)
        if probe.ok:
            results.append(
                _result(
                    "pass",
                    "install.precheck.capability_ok",
                    "Capabilities: the LOHA table loads and reads back (kernel {kernel}, {nft})",
                    kernel=probe.kernel,
                    nft=probe.nft or "nftables",
                )
            )
            if not local_check:
                results.append(
                    _result(
                        "warn",
                        "install.precheck.local_check_missing",
                        "Capabilities: C9, the nftables fib match, is missing; LISTEN_IPS that are not on this "
                        "host would still be mapped, so traffic from internal clients and this host to them would be "
                        "redirected to the backends. " + C9_REMEDY,
                    )
                )
            for component, found_version, verified in unverified_versions(adapter, kernel_release=kernel_release):
                results.append(
                    _result(
                        "warn",
                        "install.precheck.version_unverified",
                        "{component} {found} is below the lowest verified version {verified}; it passed the capability probe but is unverified",
                        component=component,
                        found=found_version,
                        verified=verified,
                    )
                )
        else:
            results.append(
                _result(
                    "fail",
                    "install.precheck.capability_missing",
                    "Capabilities: missing {items} (kernel {kernel}, {nft}): {error}",
                    items=", ".join(probe.missing) or "unknown",
                    kernel=probe.kernel,
                    nft=probe.nft or "nftables",
                    error=probe.error,
                )
            )

    if not missing_required_dependency:
        if service_manager.unit_files_listable(adapter):
            results.append(
                _result(
                    "pass",
                    "install.precheck.systemd_ok",
                    "systemd: unit-file listing succeeded",
                )
            )
        else:
            results.append(
                _result(
                    "fail",
                    "install.precheck.systemd_fail",
                    "systemd: unable to query unit files",
                )
            )

    if dry_run:
        results.append(
            _result(
                "pass",
                "install.precheck.dry_run",
                "Dry-run mode: no changes will be applied",
            )
        )

    return results
