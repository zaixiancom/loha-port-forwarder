from pathlib import Path
from types import MappingProxyType
from typing import Dict, Mapping, Optional, Sequence, Tuple, Type, TypeVar


_SAVED_PAIR_MISMATCH = "loha.conf and rules.conf do not fit together: {error}. "
_DEFAULT_SNAT_REQUIRED = "DEFAULT_SNAT_IP is required when LISTEN_IPS contains multiple addresses"

# The English text of the errors raised with ``coded``, by code. The locale
# catalogs translate a code under "error.<code>"; a field that is itself an
# exception is translated with it.
ERROR_TEXT: Dict[str, str] = {
    "config_missing": "loha.conf is missing; run 'sudo loha setup' first",
    "stale_plan": (
        "stale plan: the saved configuration or rules changed since the plan was made; "
        "nothing was saved, so run the command again"
    ),
    "service_not_active": "{unit} is not active",
    "service_state_unknown": "unable to determine whether {unit} is active",
    "service_state_unknown_after_stop": "unable to determine whether {unit} is active after stop",
    "saved_pair_mismatch_either": _SAVED_PAIR_MISMATCH + (
        "If a save was interrupted, check the snapshots with 'loha config history show' and restore the "
        "pair saved before it with 'loha config rollback'; otherwise correct LISTEN_IPS in loha.conf or "
        "the rule in rules.conf by hand."
    ),
    "saved_pair_mismatch_rollback": _SAVED_PAIR_MISMATCH + (
        "If a save was interrupted, check the snapshots with 'loha config history show', "
        "then restore the pair saved before it with 'loha config rollback'."
    ),
    "saved_pair_mismatch_by_hand": _SAVED_PAIR_MISMATCH + (
        "There is no configuration snapshot to roll back to: "
        "correct LISTEN_IPS in loha.conf or the rule in rules.conf by hand."
    ),
    "default_snat_required": _DEFAULT_SNAT_REQUIRED,
    "default_snat_not_listed": "DEFAULT_SNAT_IP must be included in LISTEN_IPS",
    "default_snat_dynamic": (
        "DEFAULT_SNAT_IP cannot be set with LISTEN_IPS=dynamic: egress uses masquerade, "
        "which takes the address the external interface has at the time"
    ),
    "default_snat_leaving_dynamic": _DEFAULT_SNAT_REQUIRED + (
        ", and it is empty with LISTEN_IPS=dynamic; config set changes one key at a time, so use "
        "loha config wizard, or set LISTEN_IPS and DEFAULT_SNAT_IP together in loha.conf and run loha reload"
    ),
}

_E = TypeVar("_E", bound="LohaError")


class LohaError(Exception):
    """Base class for LOHA domain errors."""

    text_code: Optional[str] = None
    text_fields: Mapping[str, object] = MappingProxyType({})

    @classmethod
    def coded(cls: Type[_E], code: str, **fields: object) -> _E:
        """The error whose message is ERROR_TEXT[code], kept as a code so it can be translated.

        Only for the classes built from a message alone.
        """
        error = cls(ERROR_TEXT[code].format(**fields))
        error.text_code = code
        error.text_fields = fields
        return error


class PrivilegeError(LohaError):
    """Raised when a management operation lacks the required privileges."""


class ConfigSyntaxError(LohaError):
    """Raised when loha.conf does not match the expected syntax contract."""


class ConfigValidationError(LohaError):
    """Raised when config values violate the canonical model."""


class ConfigValueError(ConfigValidationError):
    """A configuration change refused for the values it gives; the saved loha.conf loaded.

    ``cause`` is the refusal, whose message this one repeats; ``details``
    names the keys the change gave.
    """

    def __init__(self, cause: ConfigValidationError, *, keys: Sequence[str]) -> None:
        super().__init__(str(cause))
        self.cause = cause
        self.details: Dict[str, object] = {"keys": sorted(keys)}


class ConfigMissingError(FileNotFoundError):
    """loha.conf is missing or empty: LOHA is not configured yet."""

    text_code = "config_missing"
    text_fields: Mapping[str, object] = MappingProxyType({})

    def __init__(self) -> None:
        super().__init__(ERROR_TEXT["config_missing"])


_GENERAL_RULE_NOTE = "; a general rule applies on every listen address, so no rule for one address may share its ports"
_OVERLAP = "original listening port/range ({listen}) overlaps with "

# The English text of each rules error, by code. The locale catalogs translate
# a code under "rules.error.<code>"; a code they lack is shown in English.
RULES_ERROR_TEXT: Dict[str, str] = {
    "backend_name": "backend names must start with a letter and contain only letters, digits, and _",
    "invalid_ipv4": "invalid IPv4 value: {value}",
    "loopback_backend": "loopback addresses cannot be backends: {value}",
    "invalid_proto": "protocol must be tcp or udp",
    "backend_missing": "backend ({name}) does not exist",
    "ipv6_listen_unsupported": "IPv6 listen addresses are not supported yet",
    "port_range": "port must be within 1..65535",
    "invalid_port_range": "invalid port range: {text}",
    "invalid_port_offset": "invalid +offset port syntax: {text}",
    "invalid_port_syntax": "invalid port syntax: {text}",
    "overlap_with_line": _OVERLAP + "line {seen_lineno} ({proto} {seen_listen})",
    "overlap_with_line_general": _OVERLAP + "line {seen_lineno} ({proto} {seen_listen})" + _GENERAL_RULE_NOTE,
    "overlap_with_existing": _OVERLAP + "existing rule ({proto} {seen_listen})",
    "overlap_with_existing_general": _OVERLAP + "existing rule ({proto} {seen_listen})" + _GENERAL_RULE_NOTE,
    "mapping_limit": "rules expand to {count:,} port mappings, above the limit of {limit:,}",
    "destination_range_required": "original listening port is a range, so destination port must also be a range",
    "destination_single_required": (
        "original listening port is a single port, so destination port must also be a single port"
    ),
    "destination_range_length": "destination port range length must match original range length",
    "backend_columns": "BACKEND requires exactly 2 columns",
    "duplicate_backend": "duplicate backend {name}",
    "port_columns": "PORT requires exactly 4 columns",
    "unknown_type": "unknown rule type ({kind})",
    "backend_not_found": "backend not found: {name}",
    "backend_referenced": "backend {name} is still referenced by a PORT rule",
    "port_rule_not_found": "port rule not found: {proto} {listen}",
    "port_prune_filter": "port prune requires at least one filter",
    "port_prune_none": "no rules matched the prune filters",
    "listen_ip_not_allowed": "rule {proto} {listen} uses {address}, which is not in LISTEN_IPS",
    "listen_ip_dynamic_mode": "rule {proto} {listen} names a listen address; with LISTEN_IPS=dynamic a rule gives only the port",
    "listen_ip_not_allowed_change": (
        "rule {proto} {listen} uses {address}, which the new LISTEN_IPS does not include; keep {address} in "
        "LISTEN_IPS, or first change that rule: run loha port rm {proto} {listen} and add it again, "
        "or edit rules.conf from the loha menu"
    ),
    "listen_ip_dynamic_mode_change": (
        "rule {proto} {listen} names a listen address, and with LISTEN_IPS=dynamic a rule gives only the port; "
        "first run loha port rm {proto} {listen} and add the rule again with only the port, "
        "or edit rules.conf from the loha menu, then set LISTEN_IPS again"
    ),
    "duplicate_dnat_key": "render would generate duplicate {map_name} key ({dnat_key}) for conflicting targets ({previous} vs {target})",
    "listener_scan_unavailable": "listener scan unavailable; use --force to override",
    "listener_conflict": "listener conflict detected on {proto} {ports}; use --force to override",
}


class RulesError(LohaError):
    """A rules.conf error, carried as a code and the values its text needs.

    Callers that classify or translate the error read ``code``, ``fields`` and
    ``lineno``; the English message is built from them, so rewording it cannot
    change how an error is classified or translated.
    """

    def __init__(self, code: str, *, lineno: Optional[int] = None, **fields: object) -> None:
        self.code = code
        self.fields = fields
        self.lineno = lineno
        detail = RULES_ERROR_TEXT[code].format(**fields)
        super().__init__(detail if lineno is None else f"line {lineno}: {detail}")

    def at_line(self, lineno: int) -> "RulesError":
        """The same error, reported on line ``lineno`` of rules.conf."""
        return type(self)(self.code, lineno=lineno, **self.fields)


class RulesSyntaxError(RulesError):
    """Raised when rules.conf contains invalid syntax."""


class RulesValidationError(RulesError):
    """Raised when rules.conf violates semantic validation rules."""


class ControlLockError(LohaError):
    """Raised when the control-plane transaction lock cannot be acquired."""


class ControlStateError(LohaError):
    """Raised when control-plane metadata cannot be reconciled safely."""


class StalePlanError(ControlStateError):
    """The saved files changed after a plan was made from them, so nothing was saved; running again is safe."""


class ApplyError(LohaError):
    """Raised when a system apply path fails."""


class CommandTimeoutError(ApplyError):
    """An external command ran past its limit and was killed."""

    def __init__(self, argv: Sequence[str], timeout_seconds: float) -> None:
        super().__init__(f"{' '.join(argv[:3])} timed out after {timeout_seconds:g} seconds and was killed")


class DroppedButUnverifiedError(ApplyError):
    """A reload dropped connections, but the runtime it left is not verified; ``details`` has what it dropped."""

    def __init__(self, message: str, *, details: Dict[str, object]) -> None:
        super().__init__(message)
        self.details = details


class CapabilityMissing(ApplyError):
    """The capability probe found this system cannot load the LOHA table.

    Raised when nft refused a commit and the probe named what is missing, and
    when choosing the dynamic listen mode is probed before it is saved. The
    probe's kernel, nft version and nft's refusal are kept for a translated
    report; they are empty where the caller did not give them.
    """

    def __init__(
        self, message: str, *, missing: Tuple[str, ...], kernel: str = "", nft: str = "", error: str = ""
    ) -> None:
        super().__init__(message)
        self.missing = missing
        self.kernel = kernel
        self.nft = nft
        self.error = error


class ExternalInterfaceError(ApplyError):
    """The external binding cannot be used because of the interfaces it found.

    ``interfaces`` carries those names, and is empty when none was found, so
    doctor can tell the cause and report the names without parsing the English
    message.
    """

    def __init__(self, message: str, *, interfaces: Tuple[str, ...]) -> None:
        super().__init__(message)
        self.interfaces = interfaces


SYSCTL_SYNC_FAILED_TEXT = "Configuration saved, but runtime sysctl synchronization failed: {error}"


class SysctlSyncError(ApplyError):
    """The configuration was saved, but writing or applying its sysctl files failed.

    ``cause`` is what failed, kept so the message can be translated when
    LOHA translates that error.
    """

    def __init__(self, cause: BaseException) -> None:
        super().__init__(SYSCTL_SYNC_FAILED_TEXT.format(error=cause))
        self.cause = cause


class ConnectionsError(LohaError):
    """Raised when --drop-connections cannot probe ctnetlink or leaves revoked entries."""

    def __init__(self, message: str, *, code: str, details: Dict[str, object]) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


class HistoryError(LohaError):
    """Raised when snapshot or rollback handling fails."""

    def __init__(self, message: str, *, rescue_dir: Optional[Path] = None, recovered: bool = False) -> None:
        super().__init__(message)
        self.rescue_dir = rescue_dir
        self.recovered = recovered


class LocaleLintError(LohaError):
    """Raised when locale catalogs fail strict linting."""


# The English text of each reason a path fails the path rule, by code. The
# locale catalogs translate a code under "path.unsafe.<code>".
UNSAFE_PATH_REASON_TEXT: Dict[str, str] = {
    "owner": "{level} is owned by uid {uid}, not by root",
    "writable": "{level} is writable by group or others",
    "not_directory": "{level} is not a directory",
    "symlink_below_sticky": "{level} is a symbolic link in a sticky directory",
    "missing_below_sticky": "{level} does not exist and its parent is a sticky directory",
    "sticky_target": "{level} is a sticky directory, and LOHA does not create anything directly in one",
    "symlink_loop": "{level} leads through too many symbolic links",
    "dangling_symlink": "{level} is a symbolic link to something that does not exist",
    "parent_reference": "{level} goes up with '..'; give the path without it",
    "symlink_in_tree": "{level} is a symbolic link, and an install source must not contain any",
}
UNSAFE_PATH_TEXT = "refusing unsafe path {path}: {detail}"


# The English text for a file in a shared directory that LOHA refuses to
# replace or remove because it lacks the marker line, by action. The locale
# catalogs translate it under "path.unmarked.<action>".
UNMARKED_FILE_TEXT: Dict[str, str] = {
    "replace": (
        "refusing to replace {path}: it lacks the line that marks the files LOHA writes, "
        "so another program or the administrator owns it; move it aside and run the command again"
    ),
    "remove": (
        "refusing to remove {path}: it lacks the line that marks the files LOHA writes, "
        "so another program or the administrator owns it; move it aside and run the command again"
    ),
}


NOT_UTF8_TEXT = "{path} is not UTF-8 text: the byte {byte} at offset {offset} cannot be decoded"


class NotUtf8Error(UnicodeDecodeError):
    """A file LOHA reads as text is not UTF-8; unlike the codec's own error, it names the file."""

    def __init__(self, path: Path, error: UnicodeDecodeError) -> None:
        super().__init__(error.encoding, error.object, error.start, error.end, error.reason)
        self.fields = {"path": str(path), "byte": f"0x{error.object[error.start]:02x}", "offset": str(error.start)}

    def __str__(self) -> str:
        return NOT_UTF8_TEXT.format(**self.fields)


class UnmarkedFileError(OSError):
    """A file LOHA would replace or remove does not carry its marker line."""

    def __init__(self, path: Path, action: str) -> None:
        self.path = path
        self.action = action
        super().__init__(UNMARKED_FILE_TEXT[action].format(path=path))


class UnsafePathError(OSError):
    """A path LOHA would write, remove or run from fails the path rule.

    ``level`` is the directory, link or missing entry that fails it and
    ``reason`` a key of UNSAFE_PATH_REASON_TEXT; ``fields`` carries the values
    the reason text needs, so callers can translate the message.
    """

    def __init__(self, path: Path, level: Path, reason: str, **fields: object) -> None:
        self.path = path
        self.level = level
        self.reason = reason
        self.fields: Dict[str, object] = {"level": str(level), **fields}
        detail = UNSAFE_PATH_REASON_TEXT[reason].format(**self.fields)
        super().__init__(UNSAFE_PATH_TEXT.format(path=path, detail=detail))
