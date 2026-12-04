from dataclasses import dataclass
from typing import Callable, List, Optional

from .capability import read_diagnosis, unverified_versions
from .control_tx import inspect_control_plane_status
from .constants import LOHA_NFT_TABLE_NAME
from .exceptions import ApplyError
from .models import SYNCED, DoctorResult, Paths, doctor_result
from .nft_semantics import NftSemanticError, load_nft_drift_record, parse_nft_table_document
from .nft_transaction import DNAT_MAP
from .secure_fs import read_private_bytes
from .system import COMMAND_ERRORS, STATUS_OBSERVATION_TIMEOUT_SECONDS, SystemAdapter
from . import service_manager


@dataclass(frozen=True)
class SystemdState:
    manager_available: bool
    unit_exists: bool
    service_enabled: Optional[bool] = None
    service_active: Optional[bool] = None


_RUNTIME_SYNC_REASON_MESSAGES = {
    "adapter_unavailable": (
        "doctor.control.runtime_reason_adapter_unavailable",
        "Runtime sync is unverified because no live adapter was supplied",
    ),
    "service_state_unknown": (
        "doctor.control.runtime_reason_service_unknown",
        "Unable to determine whether the LOHA service is active",
    ),
    "service_inactive": (
        "doctor.control.runtime_reason_service_inactive",
        "The LOHA service is not active",
    ),
    "apply_unrecorded": (
        "doctor.control.runtime_reason_apply_unrecorded",
        "No completed apply is recorded since the service last started, reloaded or stopped; run 'loha reload'",
    ),
    "config_not_applied": (
        "doctor.control.runtime_reason_config_not_applied",
        "The saved configuration or rules are not the ones the live table was loaded from; run 'loha reload'",
    ),
    "observation_timeout": (
        "doctor.control.runtime_reason_observation_timeout",
        "A bounded runtime observation timed out",
    ),
    "nft_observation_unknown": (
        "doctor.control.runtime_reason_nft_unknown",
        "The live nft table could not be read or parsed",
    ),
    "sysctl_unverified": (
        "doctor.control.runtime_reason_sysctl_unverified",
        "Managed sysctl values could not be verified",
    ),
    "state_changed_during_observation": (
        "doctor.control.runtime_reason_state_changed",
        "Control state changed while runtime observations were collected",
    ),
}


# Only these reasons mean the live table itself differs from what LOHA last
# loaded and verified, or is gone. Nothing in LOHA changes the table between
# reconciles, and a stop removes the drift record before deleting the table, so
# another program may have done it; an nft upgrade that lists the same table
# differently has the same effect. The other reasons say only that sync is not
# proven.
_TABLE_CHANGED_REASONS = frozenset({"nft_semantic_mismatch", "nft_drift", "nft_table_missing"})


# The probes take timeout_seconds as a keyword, which a Callable parameter list cannot spell; a
# Protocol for two call sites would be more code than it saves.
def _service_probe(probe: Callable[..., Optional[bool]], adapter: SystemAdapter, unit: str) -> Optional[bool]:
    """The probe's answer, None when systemctl gave none: doctor then says the state is unknown."""

    try:
        return probe(adapter, unit, timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS)
    except COMMAND_ERRORS:
        return None


def collect_systemd_state(paths: Paths, adapter: SystemAdapter) -> SystemdState:
    manager_available = service_manager.available(adapter)
    unit_exists = paths.service_unit.exists()
    if not manager_available:
        return SystemdState(manager_available=False, unit_exists=unit_exists)
    if not unit_exists:
        return SystemdState(manager_available=True, unit_exists=False)
    return SystemdState(
        manager_available=True,
        unit_exists=True,
        service_enabled=_service_probe(service_manager.is_enabled, adapter, paths.service_unit.stem),
        service_active=_service_probe(service_manager.is_active, adapter, paths.service_unit.stem),
    )


def systemd_doctor_results(paths: Paths, state: SystemdState) -> List[DoctorResult]:
    results: List[DoctorResult] = []
    if not state.manager_available:
        return [
            doctor_result(
                "fail",
                "doctor.systemd.missing_systemctl",
                "Systemd check: missing systemctl",
            )
        ]
    if not state.unit_exists:
        return [
            doctor_result(
                "fail",
                "doctor.systemd.missing_unit_file",
                "Systemd check: missing unit file {unit}",
                unit=paths.service_unit.name,
            )
        ]

    results.append(
        doctor_result(
            "pass",
            "doctor.systemd.unit_file_exists",
            "Systemd check: unit file {unit} exists",
            unit=paths.service_unit.name,
        )
    )
    if state.service_enabled is None or state.service_active is None:
        results.append(
            doctor_result(
                "warn",
                "doctor.systemd.service_state_unknown",
                "Systemd check: service state could not be determined",
            )
        )
    if state.service_enabled is True:
        results.append(doctor_result("pass", "doctor.systemd.service_enabled", "Systemd check: loha service is enabled"))
    elif state.service_enabled is False:
        results.append(
            doctor_result("warn", "doctor.systemd.service_not_enabled", "Systemd check: loha service is not enabled")
        )
    if state.service_active is True:
        results.append(doctor_result("pass", "doctor.systemd.service_active", "Systemd check: loha service is active"))
    elif state.service_active is False:
        results.append(
            doctor_result("warn", "doctor.systemd.service_not_active", "Systemd check: loha service is not active")
        )
    return results


def _looks_like_missing_nft_table(detail: str) -> bool:
    lowered = detail.lower()
    return any(token in lowered for token in ("no such file or directory", "not found", "does not exist"))


def _loaded_and_not_stopped(paths: Paths) -> bool:
    """Whether the record of a completed reconcile is there.

    Only a completed reconcile writes it; a reconcile removes it before
    changing anything, a stop before deleting the table, and an uninstall or a
    reboot takes /run/loha with it. A record that cannot be loaded counts as
    absent, as it does for the sync status.
    """
    try:
        load_nft_drift_record(read_private_bytes(paths.nft_drift_file))
    except NftSemanticError:
        return False
    return True


def _inspect_unavailable_result(detail: str) -> DoctorResult:
    return doctor_result(
        "warn",
        "doctor.nft.inspect_unavailable",
        f"nft runtime check: unable to inspect live {LOHA_NFT_TABLE_NAME} table",
        detail=detail,
        hint_key="doctor.hint.nft_inspect_unavailable",
        hint_default="Ensure the nft command can inspect the live ruleset in this environment.",
    )


def _absent_table_result(paths: Paths, detail: str, systemd_state: SystemdState) -> DoctorResult:
    """Why the live LOHA table is absent, as far as the drift record and systemd tell."""
    if _loaded_and_not_stopped(paths):
        return doctor_result(
            "fail",
            "doctor.nft.table_deleted",
            f"nft runtime check: live {LOHA_NFT_TABLE_NAME} table is absent, but LOHA loaded it and has not been stopped since; another program may have deleted it",
            detail=detail,
            hint_key="doctor.hint.runtime_table_changed",
            hint_default="Run `sudo loha reload` to rebuild the table from the saved configuration.",
        )
    if systemd_state.manager_available and not systemd_state.unit_exists:
        return doctor_result(
            "pass",
            "doctor.nft.table_absent_service_missing",
            f"nft runtime check: live {LOHA_NFT_TABLE_NAME} table is absent because loha.service is not installed",
        )
    if systemd_state.manager_available and systemd_state.service_active is False:
        return doctor_result(
            "pass",
            "doctor.nft.table_absent_service_inactive",
            f"nft runtime check: live {LOHA_NFT_TABLE_NAME} table is absent because loha service is not active",
        )
    if systemd_state.service_active is True:
        return doctor_result(
            "fail",
            "doctor.nft.table_missing_while_active",
            f"nft runtime check: loha service is active but live {LOHA_NFT_TABLE_NAME} table is absent",
            detail=detail,
            hint_key="doctor.hint.nft_table_restore",
            hint_default="Run `loha reload` or inspect `systemctl status loha` to restore the live table.",
        )
    return doctor_result(
        "warn",
        "doctor.nft.table_absent_unknown",
        f"nft runtime check: live {LOHA_NFT_TABLE_NAME} table is absent",
        detail=detail,
        hint_key="doctor.hint.nft_table_absent",
        hint_default="Inspect loha.service state and run `loha reload` if the service should be active.",
    )


def _failed_listing_result(paths: Paths, detail: str, systemd_state: SystemdState) -> DoctorResult:
    """What a failed `nft list table` means: missing privileges, an absent table, or neither."""
    lowered = detail.lower()
    if "permission denied" in lowered or "operation not permitted" in lowered:
        return doctor_result(
            "warn",
            "doctor.nft.inspect_permission_denied",
            f"nft runtime check: unable to inspect live {LOHA_NFT_TABLE_NAME} table without elevated privileges",
            detail=detail,
            hint_key="doctor.hint.run_as_root",
            hint_default="Re-run `loha doctor` as root to inspect live nft runtime state.",
        )
    if _looks_like_missing_nft_table(detail):
        return _absent_table_result(paths, detail, systemd_state)
    return _inspect_unavailable_result(detail)


def nft_runtime_doctor_results(
    paths: Paths,
    adapter: SystemAdapter,
    *,
    systemd_state: SystemdState,
) -> List[DoctorResult]:
    if not adapter.command_exists("nft"):
        return [doctor_result("fail", "doctor.nft.missing_binary", "nft runtime check: missing nft")]

    try:
        table = adapter.run(
            ["nft", "list", "table", "ip", LOHA_NFT_TABLE_NAME],
            check=False,
            timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS,
        )
    except COMMAND_ERRORS as exc:
        return [_inspect_unavailable_result(str(exc))]
    if table.returncode != 0:
        return [_failed_listing_result(paths, table.stderr.strip() or table.stdout.strip(), systemd_state)]

    present = doctor_result("pass", "doctor.nft.table_present", f"nft runtime check: live {LOHA_NFT_TABLE_NAME} table is present")
    if f"map {DNAT_MAP}" in table.stdout:
        return [present, doctor_result("pass", "doctor.nft.dnat_map_present", "nft runtime check: dnat_rules map is present")]
    return [present, doctor_result("fail", "doctor.nft.dnat_map_missing", "nft runtime check: dnat_rules map is missing")]


def structure_doctor_results(adapter: SystemAdapter, systemd_state: SystemdState) -> List[DoctorResult]:
    """Whether LOHA's table, and with it its protection, is in effect, read-only.

    Whether the live table is the one LOHA renders for the saved state is
    judged by the sync status check; this only reports that the listing
    cannot be read, or that the table is missing or the service is not
    running.
    """
    try:
        listing = adapter.nft_table_listing("ip", LOHA_NFT_TABLE_NAME)
        if listing is not None:
            # Parsed only so that a listing nft returns but LOHA cannot read is reported as unavailable.
            parse_nft_table_document(listing, "ip", LOHA_NFT_TABLE_NAME)
    except (ApplyError, NftSemanticError, OSError, ValueError) as exc:
        return [doctor_result("warn", "doctor.structure.unavailable", "Structure check: unable to read the live LOHA table", detail=str(exc))]
    if listing is None or systemd_state.service_active is False:
        return [doctor_result(
            "warn", "doctor.structure.protection_inactive",
            "Protection check: LOHA's rules, protection included, are not in effect (the service is not running or its table is missing); kernel forwarding may still be on",
        )]
    return []


def control_plane_doctor_results(
    paths: Paths, adapter: Optional[SystemAdapter] = None
) -> List[DoctorResult]:
    status = inspect_control_plane_status(paths, adapter=adapter)
    results: List[DoctorResult] = []
    if status.sync_status == SYNCED:
        results.append(
            doctor_result(
                "pass",
                "doctor.control.runtime_synced",
                "Control-plane runtime check: desired state and runtime state are synchronized",
            )
        )
        return results
    if status.sync_reason in _TABLE_CHANGED_REASONS:
        results.append(
            doctor_result(
                "fail",
                "doctor.control.runtime_table_changed",
                "Control-plane runtime check: the live LOHA nft table was changed or deleted after LOHA loaded it; another program may have done it",
                detail_key="doctor.control.runtime_unsynced_detail",
                detail_default="sync reason: {reason}",
                hint_key="doctor.hint.runtime_table_changed",
                hint_default="Run `sudo loha reload` to rebuild the table from the saved configuration.",
                reason=status.sync_reason,
            )
        )
        return results
    results.append(
        doctor_result(
            "warn",
            "doctor.control.runtime_unsynced",
            "Control-plane runtime check: runtime synchronization is not proven",
            detail_key="doctor.control.runtime_unsynced_detail",
            detail_default="sync reason: {reason}",
            reason=status.sync_reason,
        )
    )
    reason_message = _RUNTIME_SYNC_REASON_MESSAGES.get(status.sync_reason)
    if reason_message is not None:
        reason_key, reason_default = reason_message
        results.append(doctor_result("warn", reason_key, reason_default))
    return results


def capability_doctor_results(paths: Paths, adapter: SystemAdapter) -> List[DoctorResult]:
    """Read only: what the loader's probe found, and versions below the verified ones."""
    results: List[DoctorResult] = []
    try:
        diagnosis = read_diagnosis(paths.capability_diagnosis_file)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        results.append(
            doctor_result("warn", "doctor.capability.unreadable", "Capability check: the loader's last diagnosis is unreadable", detail=str(exc))
        )
    else:
        if diagnosis is not None and not diagnosis.ok:
            results.append(
                doctor_result(
                    "fail",
                    "doctor.capability.missing",
                    "Capability check: nft refused the last LOHA commit; this system lacks {items}",
                    detail_key="doctor.capability.missing_detail",
                    detail_default="kernel {kernel}, {nft}; nft said: {error}",
                    items=", ".join(diagnosis.missing) or "an unidentified capability",
                    kernel=diagnosis.kernel,
                    nft=diagnosis.nft or "nftables",
                    error=diagnosis.error,
                )
            )
        else:
            results.append(
                doctor_result("pass", "doctor.capability.none", "Capability check: no missing capability recorded since boot")
            )
    for component, found, verified in unverified_versions(adapter):
        results.append(
            doctor_result(
                "warn",
                "doctor.capability.unverified",
                "Capability check: {component} {found} is below the lowest verified version {verified} (unverified)",
                component=component,
                found=found,
                verified=verified,
            )
        )
    return results
