from dataclasses import replace
from pathlib import Path
from typing import Callable, Dict, List, Literal, Mapping, Optional

from .i18n import translate_text
from .input_parsing import is_ascii_digits
from .models import CanonicalConfig, ConntrackStatusReport, DoctorResult, Paths, doctor_result
from .system import SystemAdapter
from .system_features import (
    CONNTRACK_BUCKETS_KEY,
    CONNTRACK_MAX_KEY,
    build_sysctl_policy,
    observe_optional_text,
    system_feature_file_payloads,
)


# The verdicts _conntrack_runtime_state can return. As its return type, this
# makes the type checker reject any other value, and a test checks that each
# one has a description, so a new state cannot reach status output without one.
ConntrackRuntimeState = Literal[
    "component_unavailable",
    "system",
    "system_managed",
    "component_missing",
    "component_mismatch",
    "runtime_unavailable",
    "mismatch",
    "bucket_mismatch",
    "match",
]


def describe_conntrack_runtime(
    report: ConntrackStatusReport,
    *,
    translate: Optional[Callable[[str, str], str]] = None,
) -> str:
    if report.runtime_state == "system":
        return translate_text(
            translate,
            "system_feature.conntrack.runtime.system",
            "system mode; LOHA does not manage conntrack",
        )
    if report.runtime_state == "system_managed":
        return translate_text(
            translate,
            "system_feature.conntrack.runtime.system_managed",
            "configured as system, but LOHA-managed conntrack config files are still present",
        )
    if report.runtime_state == "component_unavailable":
        errors = "; ".join(
            error
            for error in (report.sysctl_read_error, report.modprobe_read_error)
            if error
        )
        return translate_text(
            translate,
            "system_feature.conntrack.runtime.component_unavailable",
            "configured as {mode}, but conntrack tuning components cannot be safely read ({error})",
            mode=report.configured_mode,
            error=errors,
        )
    if report.runtime_state == "component_missing":
        return translate_text(
            translate,
            "system_feature.conntrack.runtime.component_missing",
            "configured as {mode}, but conntrack tuning components are unavailable",
            mode=report.configured_mode,
        )
    if report.runtime_state == "component_mismatch":
        return translate_text(
            translate,
            "system_feature.conntrack.runtime.component_mismatch",
            "configured as {mode}, but the LOHA-managed conntrack tuning files differ from the configured target; "
            "run `loha reload` to rewrite them",
            mode=report.configured_mode,
        )
    if report.runtime_state == "runtime_unavailable":
        errors = "; ".join(f"{name}: {error}" for name, error in sorted(report.runtime_read_errors.items()))
        return translate_text(
            translate,
            "system_feature.conntrack.runtime.unavailable",
            "configured as {mode}, but conntrack runtime values cannot be safely read ({error})",
            mode=report.configured_mode,
            error=errors,
        )
    if report.runtime_state == "match":
        return translate_text(
            translate,
            "system_feature.conntrack.runtime.match",
            "matches runtime nf_conntrack_max={runtime_max} for mode {mode}",
            runtime_max=report.runtime_max,
            mode=report.configured_mode,
        )
    if report.runtime_state == "bucket_mismatch":
        return translate_text(
            translate,
            "system_feature.conntrack.runtime.bucket_mismatch",
            "runtime nf_conntrack_max matches mode {mode}, but nf_conntrack_buckets={runtime_buckets} "
            "(expected {expected_buckets})",
            mode=report.configured_mode,
            runtime_buckets=report.runtime_buckets,
            expected_buckets=report.expected_buckets,
        )
    if report.runtime_state == "mismatch":
        return translate_text(
            translate,
            "system_feature.conntrack.runtime.mismatch",
            "configured as {mode}, but runtime nf_conntrack_max={runtime_max} (expected {expected_max})",
            mode=report.configured_mode,
            runtime_max=report.runtime_max or "N/A",
            expected_max=report.expected_max,
        )
    raise ValueError(f"unknown conntrack runtime state: {report.runtime_state}")


def _read_runtime_value(
    adapter: SystemAdapter, path: Path, name: str, read_errors: Dict[str, str]
) -> str:
    value, error, missing = observe_optional_text(adapter, path)
    if error:
        read_errors[name] = error
    elif missing:
        read_errors[name] = "missing or empty"
    return value.strip()


def _conntrack_runtime_state(report: ConntrackStatusReport) -> ConntrackRuntimeState:
    if report.sysctl_read_error or report.modprobe_read_error:
        return "component_unavailable"
    if report.configured_mode == "system":
        return "system_managed" if report.sysctl_file_present or report.modprobe_file_present else "system"
    if not report.sysctl_file_present or not report.modprobe_file_present:
        return "component_missing"
    if not report.sysctl_matches_expected or not report.modprobe_matches_expected:
        return "component_mismatch"
    if (
        report.runtime_read_errors
        or not is_ascii_digits(report.runtime_max)
        or not is_ascii_digits(report.runtime_buckets)
    ):
        return "runtime_unavailable"
    if int(report.runtime_max) != report.expected_max:
        return "mismatch"
    return "bucket_mismatch" if int(report.runtime_buckets) != report.expected_buckets else "match"


def collect_conntrack_status(
    paths: Paths,
    config: CanonicalConfig,
    adapter: SystemAdapter,
    *,
    runtime_paths: Optional[Mapping[str, Path]] = None,
) -> ConntrackStatusReport:
    runtime_paths = runtime_paths or {}
    policy = build_sysctl_policy(config)
    expected_max = int(
        next((target.value for target in policy.owned_targets if target.key == CONNTRACK_MAX_KEY), "0")
    )
    expected_buckets = int(
        next((target.value for target in policy.owned_targets if target.key == CONNTRACK_BUCKETS_KEY), "0")
    )
    payloads = system_feature_file_payloads(config, policy=policy)
    expected_sysctl_content = payloads["conntrack_sysctl"]
    expected_modprobe_content = payloads["conntrack_modprobe"]

    sysctl_text, sysctl_read_error, sysctl_missing = observe_optional_text(adapter, paths.conntrack_sysctl)
    modprobe_text, modprobe_read_error, modprobe_missing = observe_optional_text(adapter, paths.conntrack_modprobe)
    runtime_read_errors: Dict[str, str] = {}
    runtime_max = _read_runtime_value(
        adapter, runtime_paths.get("max", Path("/proc/sys/net/netfilter/nf_conntrack_max")), "max", runtime_read_errors
    )
    runtime_buckets = _read_runtime_value(
        adapter,
        runtime_paths.get("buckets", Path("/proc/sys/net/netfilter/nf_conntrack_buckets")),
        "buckets",
        runtime_read_errors,
    )
    report = ConntrackStatusReport(
        configured_mode=config["CONNTRACK_MODE"],
        expected_max=expected_max,
        expected_buckets=expected_buckets,
        expected_sysctl_content=expected_sysctl_content,
        expected_modprobe_content=expected_modprobe_content,
        sysctl_file_present=not sysctl_missing,
        modprobe_file_present=not modprobe_missing,
        sysctl_matches_expected=not sysctl_missing and sysctl_text == expected_sysctl_content,
        modprobe_matches_expected=not modprobe_missing and modprobe_text == expected_modprobe_content,
        runtime_max=runtime_max,
        runtime_buckets=runtime_buckets,
        runtime_state="",
        sysctl_read_error=sysctl_read_error,
        modprobe_read_error=modprobe_read_error,
        runtime_read_errors=runtime_read_errors,
    )
    # The state is a verdict over everything observed above.
    return replace(report, runtime_state=_conntrack_runtime_state(report))


def format_conntrack_status_lines(
    report: ConntrackStatusReport,
    *,
    translate: Optional[Callable[[str, str], str]] = None,
) -> List[str]:
    lines = [
        translate_text(
            translate,
            "system_feature.conntrack.status.mode_line",
            "Conntrack mode: {mode}",
            mode=report.configured_mode,
        )
    ]
    if report.configured_mode != "system":
        lines.append(
            translate_text(
                translate,
                "system_feature.conntrack.status.configured_target",
                "Configured target: nf_conntrack_max={target_max}, nf_conntrack_buckets={buckets}",
                target_max=report.expected_max,
                buckets=report.expected_buckets,
            )
        )
    source_bits = []
    if report.sysctl_file_present:
        source_bits.append(translate_text(translate, "system_feature.conntrack.status.source_sysctl", "sysctl file present"))
    if report.modprobe_file_present:
        source_bits.append(translate_text(translate, "system_feature.conntrack.status.source_modprobe", "modprobe file present"))
    if not source_bits:
        source_bits.append(
            translate_text(translate, "system_feature.conntrack.status.source_none", "no LOHA-managed tuning files present")
        )
    lines.append(
        translate_text(
            translate,
            "system_feature.conntrack.status.source",
            "Source: {source}",
            source=", ".join(source_bits),
        )
    )
    runtime_bits = [f"nf_conntrack_max={report.runtime_max or 'N/A'}"]
    if report.runtime_buckets:
        runtime_bits.append(f"nf_conntrack_buckets={report.runtime_buckets}")
    lines.append(
        translate_text(
            translate,
            "system_feature.conntrack.status.current_runtime",
            "Current runtime: {runtime}",
            runtime=", ".join(runtime_bits),
        )
    )
    lines.append(
        translate_text(
            translate,
            "system_feature.conntrack.status.runtime",
            "Runtime: {runtime}",
            runtime=describe_conntrack_runtime(report, translate=translate),
        )
    )
    return lines


def _conntrack_config_result(report: ConntrackStatusReport) -> DoctorResult:
    if report.configured_mode == "system":
        if report.sysctl_file_present or report.modprobe_file_present:
            return doctor_result(
                "warn",
                "doctor.conntrack.config.system_still_managed",
                "Conntrack config check: CONNTRACK_MODE=system but LOHA-managed conntrack files are still present",
            )
        return doctor_result(
            "pass",
            "doctor.conntrack.config.system_coherent",
            "Conntrack config check: system mode is coherent",
        )
    if not report.sysctl_file_present or not report.modprobe_file_present:
        return doctor_result(
            "warn",
            "doctor.conntrack.config.files_missing",
            "Conntrack config check: LOHA-managed conntrack tuning files are missing",
            detail_key="doctor.conntrack.config.files_missing_detail",
            detail_default="sysctl={sysctl} modprobe={modprobe}",
            sysctl="present" if report.sysctl_file_present else "missing",
            modprobe="present" if report.modprobe_file_present else "missing",
        )
    if not report.sysctl_matches_expected or not report.modprobe_matches_expected:
        return doctor_result(
            "warn",
            "doctor.conntrack.config.files_mismatch",
            "Conntrack config check: LOHA-managed conntrack tuning files do not match the configured target",
        )
    return doctor_result(
        "pass",
        "doctor.conntrack.config.files_present",
        "Conntrack config check: {mode} mode files are present",
        mode=report.configured_mode,
    )


def _conntrack_runtime_result(report: ConntrackStatusReport) -> DoctorResult:
    if not report.runtime_max or not report.runtime_buckets:
        unavailable = []
        if not report.runtime_max:
            unavailable.append("nf_conntrack_max")
        if not report.runtime_buckets:
            unavailable.append("nf_conntrack_buckets")
        details = [f"{name}: {error}" for name, error in sorted(report.runtime_read_errors.items())]
        return doctor_result(
            "warn",
            "doctor.conntrack.runtime.unavailable",
            "Conntrack runtime check: unable to read {names}",
            detail="unavailable=" + ", ".join(unavailable + details),
            names=", ".join(unavailable),
        )
    if not is_ascii_digits(report.runtime_max):
        return doctor_result(
            "warn",
            "doctor.conntrack.runtime.non_numeric",
            "Conntrack runtime check: nf_conntrack_max is not numeric",
            detail_key="doctor.detail.current_value",
            detail_default="current={current}",
            current=report.runtime_max,
        )
    if int(report.runtime_max) != report.expected_max:
        return doctor_result(
            "warn",
            "doctor.conntrack.runtime.max_mismatch",
            "Conntrack runtime check: nf_conntrack_max differs from the configured target",
            detail_key="doctor.conntrack.runtime.max_mismatch_detail",
            detail_default="runtime={runtime} expected={expected}",
            runtime=report.runtime_max,
            expected=report.expected_max,
        )
    if not is_ascii_digits(report.runtime_buckets):
        return doctor_result(
            "warn",
            "doctor.conntrack.runtime.buckets_non_numeric",
            "Conntrack runtime check: nf_conntrack_buckets is not numeric",
            detail_key="doctor.detail.current_value",
            detail_default="current={current}",
            current=report.runtime_buckets,
        )
    if int(report.runtime_buckets) != report.expected_buckets:
        return doctor_result(
            "warn",
            "doctor.conntrack.runtime.buckets_mismatch",
            "Conntrack runtime check: nf_conntrack_buckets differs from the configured target",
            detail_key="doctor.conntrack.runtime.buckets_mismatch_detail",
            detail_default="runtime={runtime} expected={expected}",
            runtime=report.runtime_buckets,
            expected=report.expected_buckets,
        )
    return doctor_result(
        "pass",
        "doctor.conntrack.runtime.match",
        "Conntrack runtime check: runtime values match the configured target",
        detail=f"nf_conntrack_max={report.runtime_max} nf_conntrack_buckets={report.runtime_buckets}",
    )


def conntrack_doctor_results(report: ConntrackStatusReport) -> List[DoctorResult]:
    """Check the tuning files, then the runtime values; system mode owns no runtime target."""

    if report.configured_mode == "system":
        return [_conntrack_config_result(report)]
    return [_conntrack_config_result(report), _conntrack_runtime_result(report)]
