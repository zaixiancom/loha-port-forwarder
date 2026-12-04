from pathlib import Path
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from .i18n import translate_text
from .models import CanonicalConfig, DoctorResult, Paths, RPFilterStatusReport, doctor_result
from .system import SystemAdapter
from .system_features import (
    ALL_RP_FILTER_KEY,
    SysctlKey,
    SysctlPolicy,
    build_sysctl_policy,
    observe_optional_text,
    parse_sysctl_key_name,
    parse_sysctl_text,
    rp_filter_key,
    rp_filter_target_ifaces,
    system_feature_file_payloads,
)


def _extract_rp_filter_values(entries: Mapping[str, str]) -> Tuple[str, str, Dict[str, str]]:
    """Decode supported dotted and slash declarations through structured keys."""

    iface_values: Dict[str, str] = {}
    default_value = ""
    all_value = ""
    for raw_key, value in entries.items():
        try:
            key = parse_sysctl_key_name(raw_key)
        except ValueError:
            continue
        if len(key) != 5 or key[:3] != ("net", "ipv4", "conf") or key[-1] != "rp_filter":
            continue
        iface = key[3]
        if iface == "all":
            all_value = value
        elif iface == "default":
            default_value = value
        else:
            iface_values[iface] = value
    return default_value, all_value, iface_values


def _detect_rp_filter_mode(default_value: str, all_value: str, iface_values: Mapping[str, str]) -> str:
    """Classify LOHA's sysctl file as loose_scoped, system (no rp_filter lines) or custom."""
    if not iface_values and not default_value and not all_value:
        return "system"

    effective_values = {
        iface: _rp_filter_classification_value(all_value, value)
        for iface, value in iface_values.items()
    }
    known_effective = tuple(value for value in effective_values.values() if value)
    if known_effective and all(value == "2" for value in known_effective):
        return "loose_scoped"
    return "custom"


def _rp_filter_effective_value(all_value: str, iface_value: str) -> str:
    if all_value in {"0", "1", "2"} and iface_value in {"0", "1", "2"}:
        return str(max(int(all_value), int(iface_value)))
    return ""


def evaluate_rp_filter_policy(
    config: CanonicalConfig,
    observed_values: Mapping[SysctlKey, str],
) -> Tuple[str, Dict[str, str]]:
    """Evaluate policy-owned interface effects as match, mismatch, or unknown.

    The existing status vocabulary calls unknown ``unavailable``.  It remains
    distinct from a policy match, including when all/interface values are
    missing or outside the kernel's 0/1/2 domain.
    """

    policy = build_sysctl_policy(config)
    if config["RP_FILTER_MODE"] == "system":
        return "system", {}
    target_by_iface = {
        target.key[3]: target
        for target in policy.owned_targets
        if len(target.key) == 5
        and target.key[:3] == ("net", "ipv4", "conf")
        and target.key[-1] == "rp_filter"
    }
    if not target_by_iface:
        return "unavailable", {}
    all_value = observed_values.get(ALL_RP_FILTER_KEY, "")
    effective_values: Dict[str, str] = {}
    for iface, target in target_by_iface.items():
        actual = observed_values.get(target.key, "")
        effective_values[iface] = _rp_filter_effective_value(all_value, actual) or "N/A"
    if any(value == "N/A" for value in effective_values.values()):
        return "unavailable", effective_values
    if all(
        effective_values[iface] == target.value
        for iface, target in target_by_iface.items()
    ):
        return "match", effective_values
    return "mismatch", effective_values


def _rp_filter_classification_value(all_value: str, iface_value: str) -> str:
    """Classify observed values while keeping missing operands non-applicable."""
    return _rp_filter_effective_value(all_value, iface_value) or (iface_value if not all_value else "")


def _format_rp_filter_effective(all_value: str, iface_value: str) -> str:
    return _rp_filter_effective_value(all_value, iface_value) or "N/A"


def format_rp_filter_scope(
    target_ifaces: Iterable[str],
    default_value: str,
    all_value: str,
    iface_values: Mapping[str, str],
) -> str:
    left = f"default={default_value or 'unset'}, all={all_value or 'unset'}"
    rendered_ifaces = []
    for iface in target_ifaces:
        value = iface_values.get(iface, "unset")
        effective = _format_rp_filter_effective(all_value, value)
        rendered_ifaces.append(f"{iface}={value}(eff={effective})")
    right = ", ".join(rendered_ifaces) if rendered_ifaces else "interfaces=none"
    return f"{left}; {right}"


def describe_rp_filter_source(
    report: RPFilterStatusReport,
    *,
    translate: Optional[Callable[[str, str], str]] = None,
) -> str:
    if report.file_read_error:
        return translate_text(
            translate,
            "system_feature.rpfilter.source.read_error",
            "Unable to read the LOHA-managed rp_filter sysctl file: {error}.",
            error=report.file_read_error,
        )
    if report.configured_mode == "system":
        if report.file_present and report.file_mode != "system":
            return translate_text(
                translate,
                "system_feature.rpfilter.source.system_still_managed",
                "Existing LOHA-managed sysctl content still drives rp_filter even though system mode is configured.",
            )
        return translate_text(
            translate,
            "system_feature.rpfilter.source.system_clean",
            "No LOHA-managed rp_filter values are required in system mode; LOHA only ensures ip_forward=1.",
        )
    if not report.file_present:
        return translate_text(
            translate,
            "system_feature.rpfilter.source.missing_file",
            "Expected LOHA-managed rp_filter sysctl file is missing.",
        )
    if report.file_matches_expected:
        return translate_text(
            translate,
            "system_feature.rpfilter.source.file_match",
            "LOHA-managed rp_filter sysctl file matches configured mode {mode}.",
            mode=report.configured_mode,
        )
    return translate_text(
        translate,
        "system_feature.rpfilter.source.file_mismatch",
        "LOHA-managed rp_filter sysctl file is present but currently resolves to {mode}.",
        mode=report.file_mode,
    )


# Every runtime description takes the same values; a match also says
# whether the unmanaged scope could be confirmed.
_RP_FILTER_RUNTIME_MESSAGES: Dict[str, Tuple[str, str]] = {
    "system": (
        "system_feature.rpfilter.runtime.system",
        "system mode is configured and runtime rp_filter is not LOHA-managed (current={current}; {scope})",
    ),
    "system_managed": (
        "system_feature.rpfilter.runtime.system_managed",
        "configured as system, but runtime rp_filter is still LOHA-managed (current={current}; {scope})",
    ),
    "file_unavailable": (
        "system_feature.rpfilter.runtime.file_unavailable",
        "configured as system, but whether LOHA still manages rp_filter is unknown because its sysctl file cannot be read (current={current}; {scope})",
    ),
    "match": (
        "system_feature.rpfilter.runtime.match",
        "matches the configured rp_filter mode (current={current}; {scope})",
    ),
    "no_file": (
        "system_feature.rpfilter.runtime.no_file",
        "configured mode cannot be enforced because the LOHA-managed sysctl file is missing (current={current}; {scope})",
    ),
    "runtime_unavailable": (
        "system_feature.rpfilter.runtime.unavailable",
        "target interface effective rp_filter values are unavailable (current={current}; {scope})",
    ),
}
_RP_FILTER_RUNTIME_MISMATCH = (
    "system_feature.rpfilter.runtime.mismatch",
    "does not match the configured rp_filter mode (current={current}; {scope})",
)
_RP_FILTER_MATCH_BY_UNMANAGED_STATE: Dict[str, Tuple[str, str]] = {
    "unavailable": (
        "system_feature.rpfilter.runtime.match_unmanaged_unavailable",
        "target interface effective values match the configured rp_filter mode, but the unmanaged scope is unavailable (current={current}; {scope})",
    ),
    "custom": (
        "system_feature.rpfilter.runtime.match_unmanaged",
        "target interface effective values match the configured rp_filter mode, but the unmanaged scope contains custom values (current={current}; {scope})",
    ),
}


def describe_rp_filter_runtime(
    report: RPFilterStatusReport,
    *,
    translate: Optional[Callable[[str, str], str]] = None,
) -> str:
    if report.runtime_state == "match" and report.runtime_unmanaged_state in _RP_FILTER_MATCH_BY_UNMANAGED_STATE:
        key, default = _RP_FILTER_MATCH_BY_UNMANAGED_STATE[report.runtime_unmanaged_state]
    else:
        key, default = _RP_FILTER_RUNTIME_MESSAGES.get(report.runtime_state, _RP_FILTER_RUNTIME_MISMATCH)
    return translate_text(
        translate,
        key,
        default,
        current=report.runtime_mode,
        scope=format_rp_filter_scope(
            report.target_ifaces,
            report.runtime_default_value,
            report.runtime_all_value,
            report.runtime_iface_values,
        ),
    )


def _read_runtime_value(
    adapter: SystemAdapter,
    path: Path,
    name: str,
    read_errors: Dict[str, str],
    missing_values: List[str],
) -> str:
    """Read one /proc value, recording under name why it is unavailable."""

    value, error, missing = observe_optional_text(adapter, path)
    if error:
        read_errors[name] = error
    elif missing:
        missing_values.append(name)
    return value.strip()


def _unmanaged_interface_names(conf_base: Path, target_ifaces: Tuple[str, ...]) -> Tuple[Tuple[str, ...], str]:
    """List the interfaces LOHA does not manage, or the error that hid them."""

    try:
        return tuple(
            path.name
            for path in conf_base.iterdir()
            if path.is_dir() and not path.is_symlink() and path.name not in {"all", "default", *target_ifaces}
        ), ""
    except OSError as exc:
        return (), f"{type(exc).__name__}: {exc}"


def _unmanaged_state(
    configured_mode: str,
    unmanaged_values: Mapping[str, str],
    unmanaged_iface_names: Iterable[str],
    enumeration_error: str,
    read_errors: Mapping[str, str],
    missing_values: Iterable[str],
) -> str:
    # Valid unmanaged values are the host's own settings: with 2 on the managed
    # interfaces, max(all, 2) keeps loose_scoped intact whatever they are.
    # Only values outside the kernel's 0/1/2 domain are anomalies.
    missing = set(missing_values)
    if enumeration_error or any(
        name in read_errors or name in missing
        for name in {"all", "default", *unmanaged_iface_names}
    ):
        return "unavailable"
    if "all" not in unmanaged_values or "default" not in unmanaged_values:
        return "unavailable"
    if any(value not in {"0", "1", "2"} for value in unmanaged_values.values()):
        return "custom"
    return "system" if configured_mode == "system" else "coherent"


def _runtime_mode_and_state(
    configured_mode: str,
    target_state: str,
    unmanaged_state: str,
    file_present: bool,
    file_mode: str,
    file_read_error: str,
) -> Tuple[str, str]:
    # The runtime label follows the configured mode and the managed interfaces'
    # effective values, not the shape of the host's values.
    # In system mode only LOHA's file can show leftover management, so an
    # unreadable file leaves the answer unknown rather than "still managed".
    system_file_unavailable = configured_mode == "system" and bool(file_read_error)
    system_still_managed = file_present and file_mode != "system"
    if configured_mode == "system":
        runtime_mode = "custom" if system_still_managed else "system"
    else:
        runtime_mode = "loose_scoped" if target_state == "match" else "custom"
    if target_state == "unavailable" or unmanaged_state == "unavailable" or system_file_unavailable:
        runtime_mode = "unavailable"

    if system_file_unavailable:
        runtime_state = "file_unavailable"
    elif configured_mode == "system":
        runtime_state = "system_managed" if system_still_managed else "system"
    elif not file_present:
        runtime_state = "no_file"
    elif target_state == "match":
        runtime_state = "match"
    elif target_state == "unavailable":
        runtime_state = "runtime_unavailable"
    else:
        runtime_state = "mismatch"
    return runtime_mode, runtime_state


def _observed_target_ifaces(config: CanonicalConfig, policy: SysctlPolicy) -> Tuple[str, ...]:
    target_ifaces = tuple(
        target.key[3]
        for target in policy.owned_targets
        if len(target.key) == 5
        and target.key[:3] == ("net", "ipv4", "conf")
        and target.key[-1] == "rp_filter"
    )
    # System mode owns no rp_filter target, but keeps reading configured
    # interfaces for non-authoritative diagnostics only.
    return target_ifaces or rp_filter_target_ifaces(config)


def _read_rp_filter_file(adapter: SystemAdapter, path: Path) -> Tuple[str, str, bool, str]:
    """Return LOHA's rp_filter file text, read error, presence and detected mode."""

    text, read_error, missing = observe_optional_text(adapter, path)
    if read_error:
        return text, read_error, not missing, "read_error"
    if missing:
        return text, read_error, False, "missing"
    default_value, all_value, iface_values = _extract_rp_filter_values(parse_sysctl_text(text))
    return text, read_error, True, _detect_rp_filter_mode(default_value, all_value, iface_values)


def collect_rp_filter_status(
    paths: Paths,
    config: CanonicalConfig,
    adapter: SystemAdapter,
    *,
    runtime_paths: Optional[Mapping[str, Path]] = None,
) -> RPFilterStatusReport:
    runtime_paths = runtime_paths or {}
    policy = build_sysctl_policy(config)
    target_ifaces = _observed_target_ifaces(config, policy)
    expected_file_content = system_feature_file_payloads(config, policy=policy)["forwarding_sysctl"]
    file_text, file_read_error, file_present, file_mode = _read_rp_filter_file(adapter, paths.forwarding_sysctl)

    conf_base = runtime_paths.get("conf_base", Path("/proc/sys/net/ipv4/conf"))
    errors: Dict[str, str] = {}
    missing: List[str] = []
    runtime_ip_forward = _read_runtime_value(
        adapter, runtime_paths.get("ip_forward", Path("/proc/sys/net/ipv4/ip_forward")), "ip_forward", errors, missing
    )
    runtime_default_value = _read_runtime_value(
        adapter, runtime_paths.get("default", conf_base / "default" / "rp_filter"), "default", errors, missing
    )
    runtime_all_value = _read_runtime_value(
        adapter, runtime_paths.get("all", conf_base / "all" / "rp_filter"), "all", errors, missing
    )
    runtime_iface_values: Dict[str, str] = {}
    for iface in target_ifaces:
        value = _read_runtime_value(adapter, conf_base / iface / "rp_filter", iface, errors, missing)
        if value:
            runtime_iface_values[iface] = value

    policy_observations = {ALL_RP_FILTER_KEY: runtime_all_value}
    policy_observations.update({rp_filter_key(iface): value for iface, value in runtime_iface_values.items()})
    runtime_target_state, runtime_target_effective_values = evaluate_rp_filter_policy(config, policy_observations)
    if config["RP_FILTER_MODE"] != "system" and any(
        name in errors or name in missing for name in ("all", *target_ifaces)
    ):
        runtime_target_state = "unavailable"

    runtime_unmanaged_values = {
        name: value for name, value in (("all", runtime_all_value), ("default", runtime_default_value)) if value
    }
    unmanaged_iface_names, enumeration_error = _unmanaged_interface_names(conf_base, target_ifaces)
    for iface in sorted(unmanaged_iface_names):
        value = _read_runtime_value(adapter, conf_base / iface / "rp_filter", iface, errors, missing)
        if value:
            runtime_unmanaged_values[iface] = value

    configured_mode = config["RP_FILTER_MODE"]
    runtime_unmanaged_state = _unmanaged_state(
        configured_mode, runtime_unmanaged_values, unmanaged_iface_names, enumeration_error, errors, missing
    )
    runtime_mode, runtime_state = _runtime_mode_and_state(
        configured_mode, runtime_target_state, runtime_unmanaged_state, file_present, file_mode, file_read_error
    )
    return RPFilterStatusReport(
        configured_mode=configured_mode,
        target_ifaces=target_ifaces,
        expected_file_content=expected_file_content,
        file_present=file_present,
        file_matches_expected=file_present and file_text == expected_file_content,
        file_mode=file_mode,
        runtime_ip_forward=runtime_ip_forward,
        runtime_default_value=runtime_default_value,
        runtime_all_value=runtime_all_value,
        runtime_iface_values=runtime_iface_values,
        runtime_target_effective_values=runtime_target_effective_values,
        runtime_target_state=runtime_target_state,
        runtime_unmanaged_values=runtime_unmanaged_values,
        runtime_unmanaged_state=runtime_unmanaged_state,
        file_read_error=file_read_error,
        runtime_read_errors=errors,
        runtime_interface_enumeration_error=enumeration_error,
        runtime_missing_values=tuple(sorted(missing)),
        runtime_mode=runtime_mode,
        runtime_state=runtime_state,
    )


def format_rp_filter_status_lines(
    report: RPFilterStatusReport,
    *,
    translate: Optional[Callable[[str, str], str]] = None,
) -> List[str]:
    lines = [
        translate_text(
            translate,
            "system_feature.rpfilter.status.mode_line",
            "rp_filter mode: {mode}",
            mode=report.configured_mode,
        )
    ]
    lines.append(
        translate_text(
            translate,
            "system_feature.rpfilter.status.current_scope",
            "Current scope: {scope}",
            scope=format_rp_filter_scope(
                report.target_ifaces,
                report.runtime_default_value,
                report.runtime_all_value,
                report.runtime_iface_values,
            ),
        )
    )
    lines.append(
        translate_text(
            translate,
            "system_feature.rpfilter.status.effective_hint",
            "Effective hint: effective rp_filter is max(all, iface) per interface.",
        )
    )
    lines.append(
        translate_text(
            translate,
            "system_feature.rpfilter.status.target_effective",
            "Target effective values: {values} (state={state})",
            values=", ".join(
                f"{iface}={value}" for iface, value in report.runtime_target_effective_values.items()
            )
            or "none",
            state=report.runtime_target_state,
        )
    )
    lines.append(
        translate_text(
            translate,
            "system_feature.rpfilter.status.unmanaged_scope",
            "Unmanaged scope: {state}",
            state=report.runtime_unmanaged_state,
        )
    )
    lines.append(
        translate_text(
            translate,
            "system_feature.rpfilter.status.source",
            "Source: {source}",
            source=describe_rp_filter_source(report, translate=translate),
        )
    )
    lines.append(
        translate_text(
            translate,
            "system_feature.rpfilter.status.runtime",
            "Runtime: {runtime}",
            runtime=describe_rp_filter_runtime(report, translate=translate),
        )
    )
    return lines


def rp_filter_runtime_sysctl_results(report: RPFilterStatusReport) -> List[DoctorResult]:
    results: List[DoctorResult] = []
    if report.runtime_ip_forward == "1":
        results.append(
            doctor_result(
                "pass",
                "doctor.runtime_sysctl.ip_forward_ok",
                "Runtime sysctl check: net.ipv4.ip_forward=1",
            )
        )
    elif report.runtime_ip_forward:
        results.append(
            doctor_result(
                "warn",
                "doctor.runtime_sysctl.ip_forward_not_one",
                "Runtime sysctl check: net.ipv4.ip_forward is not 1",
                detail_key="doctor.detail.current_value",
                detail_default="current={current}",
                current=report.runtime_ip_forward,
            )
        )
    else:
        results.append(
            doctor_result(
                "warn",
                "doctor.runtime_sysctl.ip_forward_unavailable",
                "Runtime sysctl check: unable to read net.ipv4.ip_forward",
            )
        )

    if report.runtime_all_value in {"0", "1", "2"}:
        results.append(
            doctor_result(
                "pass",
                "doctor.runtime_sysctl.rp_all_ok",
                "Runtime sysctl check: net.ipv4.conf.all.rp_filter={current}",
                current=report.runtime_all_value,
            )
        )
    else:
        results.append(
            doctor_result(
                "warn",
                "doctor.runtime_sysctl.rp_all_unavailable",
                "Runtime sysctl check: net.ipv4.conf.all.rp_filter is unavailable or unexpected",
                detail_key="doctor.detail.current_value",
                detail_default="current={current}",
                current=report.runtime_all_value or "N/A",
            )
        )

    if report.runtime_default_value in {"0", "1", "2"}:
        results.append(
            doctor_result(
                "pass",
                "doctor.runtime_sysctl.rp_default_ok",
                "Runtime sysctl check: net.ipv4.conf.default.rp_filter={current}",
                current=report.runtime_default_value,
            )
        )
    else:
        results.append(
            doctor_result(
                "warn",
                "doctor.runtime_sysctl.rp_default_unavailable",
                "Runtime sysctl check: net.ipv4.conf.default.rp_filter is unavailable or unexpected",
                detail_key="doctor.detail.current_value",
                detail_default="current={current}",
                current=report.runtime_default_value or "N/A",
            )
        )
    return results


def _rp_filter_config_result(report: RPFilterStatusReport) -> DoctorResult:
    if report.file_read_error:
        return doctor_result(
            "warn",
            "doctor.rpfilter.config.file_read_error",
            "rp_filter config check: unable to read the LOHA-managed sysctl file",
            detail_key="doctor.rpfilter.config.file_read_error_detail",
            detail_default="error={error}",
            error=report.file_read_error,
        )
    if report.configured_mode == "system":
        if report.file_present and report.file_mode != "system":
            return doctor_result(
                "warn",
                "doctor.rpfilter.config.system_still_managed",
                "rp_filter config check: RP_FILTER_MODE=system but LOHA-managed rp_filter lines are still present",
                detail_key="doctor.detail.detected_file_mode",
                detail_default="detected_file_mode={mode}",
                mode=report.file_mode,
            )
        return doctor_result(
            "pass",
            "doctor.rpfilter.config.system_coherent",
            "rp_filter config check: system mode is coherent",
        )
    if not report.file_present:
        return doctor_result(
            "warn",
            "doctor.rpfilter.config.file_missing",
            "rp_filter config check: expected LOHA-managed sysctl file is missing",
        )
    if not report.file_matches_expected:
        return doctor_result(
            "warn",
            "doctor.rpfilter.config.file_mismatch",
            "rp_filter config check: current sysctl file does not match RP_FILTER_MODE",
            detail_key="doctor.detail.detected_file_mode",
            detail_default="detected_file_mode={mode}",
            mode=report.file_mode,
        )
    return doctor_result(
        "pass",
        "doctor.rpfilter.config.file_match",
        "rp_filter config check: current sysctl file matches RP_FILTER_MODE",
    )


def _rp_filter_unmanaged_result(report: RPFilterStatusReport) -> Optional[DoctorResult]:
    if report.runtime_unmanaged_state == "unavailable":
        unavailable = set(report.runtime_missing_values) | set(report.runtime_read_errors)
        if report.runtime_interface_enumeration_error:
            unavailable.add("interface enumeration")
        return doctor_result(
            "warn",
            "doctor.rpfilter.runtime.unmanaged_unavailable",
            "rp_filter runtime check: unmanaged scope is unavailable",
            detail_key="doctor.rpfilter.runtime.unmanaged_unavailable_detail",
            detail_default="unavailable={values}",
            values=", ".join(sorted(unavailable)) or "unknown",
        )
    if report.runtime_unmanaged_state == "custom":
        return doctor_result(
            "warn",
            "doctor.rpfilter.runtime.unmanaged_custom",
            "rp_filter runtime check: unmanaged scope contains custom values",
            detail_key="doctor.rpfilter.runtime.unmanaged_custom_detail",
            detail_default="unmanaged={values}",
            values=", ".join(
                f"{name}={value}" for name, value in sorted(report.runtime_unmanaged_values.items())
            ),
        )
    return None


def _rp_filter_runtime_result(report: RPFilterStatusReport) -> Optional[DoctorResult]:
    if report.runtime_state == "file_unavailable":
        return None  # The file read error is the whole finding; no runtime verdict is possible.
    if report.runtime_state in {"system", "match"}:
        if report.runtime_unmanaged_state == "unavailable":
            return None
        return doctor_result(
            "pass",
            "doctor.rpfilter.runtime.coherent",
            "rp_filter runtime check: effective runtime state is coherent",
            detail=format_rp_filter_scope(
                report.target_ifaces,
                report.runtime_default_value,
                report.runtime_all_value,
                report.runtime_iface_values,
            ),
        )
    if report.runtime_state == "system_managed":
        return doctor_result(
            "warn",
            "doctor.rpfilter.runtime.system_managed",
            "rp_filter runtime check: system mode is configured but rp_filter is still LOHA-managed",
            detail_key="doctor.detail.current_mode",
            detail_default="current={mode}",
            mode=report.runtime_mode,
        )
    if report.runtime_state == "no_file":
        return doctor_result(
            "warn",
            "doctor.rpfilter.runtime.no_file",
            "rp_filter runtime check: configured mode cannot be enforced because the sysctl file is missing",
        )
    if report.runtime_state == "runtime_unavailable":
        return doctor_result(
            "warn",
            "doctor.rpfilter.runtime.unavailable",
            "rp_filter runtime check: target interface effective values are unavailable",
            detail_key="doctor.rpfilter.runtime.unavailable_detail",
            detail_default="target_effective={values}",
            values=", ".join(
                f"{iface}={value}" for iface, value in report.runtime_target_effective_values.items()
            ),
        )
    return doctor_result(
        "warn",
        "doctor.rpfilter.runtime.mismatch",
        "rp_filter runtime check: effective runtime state does not match RP_FILTER_MODE",
        detail_key="doctor.rpfilter.runtime.mismatch_detail",
        detail_default="configured={configured} current={current}",
        configured=report.configured_mode,
        current=report.runtime_mode,
    )


def rp_filter_doctor_results(report: RPFilterStatusReport) -> List[DoctorResult]:
    """Report the sysctl file, then the unmanaged scope, then the runtime verdict."""

    results = [_rp_filter_config_result(report)]
    for result in (_rp_filter_unmanaged_result(report), _rp_filter_runtime_result(report)):
        if result is not None:
            results.append(result)
    return results
