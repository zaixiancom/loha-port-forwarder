from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, ItemsView, Optional, Sequence, Tuple

from .exceptions import LohaError

# The private directory of LOHA's lock files, next to the configuration
# directory rather than in the runtime one.
LOCK_DIRECTORY_NAME = ".loha-locks"


# The two sync states.
SYNCED = "synced"
UNSYNCED = "unsynced"


# Where the Debian package puts the program; see Paths.for_host.
PACKAGE_ROOT = Path("/usr/lib/loha-port-forwarder")


# The installed layout. The entry points take no option to move any of it:
# the service always reads /etc/loha, so a command pointed elsewhere would
# edit a configuration nothing runs, and nothing records another location for
# later commands to find. Only code, such as a test, builds another layout.
@dataclass(frozen=True)
class Paths:
    etc_dir: Path = Path("/etc/loha")
    prefix: Path = Path("/usr/local")
    run_dir: Path = Path("/run/loha")
    systemd_unit_dir: Path = Path("/etc/systemd/system")
    # Where the drop-in goes when it is not beside the unit: the package's unit
    # is in /usr/lib/systemd/system, which belongs to dpkg, so the drop-in
    # loha setup writes goes to /etc/systemd/system.
    systemd_config_dir: Optional[Path] = None
    # The Debian package installed the program files, and dpkg removes them.
    package_managed: bool = False
    # What the other kind of install leaves; the source installer refuses to
    # run beside the package, whose unit its own would hide.  The package's
    # own check is in its preinst, which runs before any of this code exists.
    other_install_markers: Tuple[Path, ...] = (
        Path("/usr/lib/systemd/system/loha.service"),
        PACKAGE_ROOT,
    )
    # The host-wide directories LOHA adds its kernel tuning files to.
    sysctl_dir: Path = Path("/etc/sysctl.d")
    modprobe_dir: Path = Path("/etc/modprobe.d")
    # Who must own each directory LOHA writes into besides root: root itself on
    # a host. Only a caller that builds the layout in code, such as a test
    # running as an ordinary user, sets another uid.
    owner_uid: int = 0

    @classmethod
    def for_host(cls, package_dir: Path = Path(__file__).resolve().parent) -> "Paths":
        """The layout of the install this program belongs to, from where its package directory is.

        dpkg puts the package directory in PACKAGE_ROOT and nothing else does,
        so only there is it the package's layout; a source install, a source
        tree or an extracted archive gets the source install's layout.  The
        location is decided by whoever installed the program as root, so
        neither a user nor the environment can choose the layout.
        """
        if package_dir.resolve().parent != PACKAGE_ROOT:
            return cls()
        return cls(
            prefix=Path("/usr"),
            systemd_unit_dir=Path("/usr/lib/systemd/system"),
            systemd_config_dir=Path("/etc/systemd/system"),
            package_managed=True,
            other_install_markers=(),
        )

    @property
    def loha_conf(self) -> Path:
        return self.etc_dir / "loha.conf"

    @property
    def rules_conf(self) -> Path:
        return self.etc_dir / "rules.conf"

    @property
    def history_dir(self) -> Path:
        return self.etc_dir / "history"

    @property
    def rollback_checkpoint_dir(self) -> Path:
        return self.history_dir / "_rollback_checkpoint"

    @property
    def forwarding_sysctl(self) -> Path:
        return self.sysctl_dir / "90-loha-forwarding.conf"

    @property
    def conntrack_sysctl(self) -> Path:
        return self.sysctl_dir / "90-loha-conntrack.conf"

    @property
    def conntrack_modprobe(self) -> Path:
        return self.modprobe_dir / "loha-conntrack.conf"

    @property
    def service_unit(self) -> Path:
        return self.systemd_unit_dir / "loha.service"

    @property
    def service_dropin(self) -> Path:
        return (self.systemd_config_dir or self.systemd_unit_dir) / "loha.service.d" / "host.conf"

    @property
    def loader_wrapper(self) -> Path:
        return self.prefix / "libexec" / "loha" / "loader.sh"

    @property
    def cli_wrapper(self) -> Path:
        return self.prefix / "bin" / "loha"

    @property
    def installer_wrapper(self) -> Path:
        return self.cli_wrapper.with_name("loha-install")

    # What an uninstall removes besides configuration and runtime state, in
    # the groups and order it removes them; nothing that dpkg owns.
    @property
    def uninstall_program_files(self) -> Tuple[Path, ...]:
        """Removed first; each must carry the marker line."""
        if self.package_managed:
            return (self.service_dropin,)
        return (self.cli_wrapper, self.loader_wrapper, self.service_unit, self.service_dropin)

    @property
    def uninstall_removes_unit(self) -> bool:
        """Whether an uninstall deletes the unit file; the package's unit is deleted by dpkg after it."""
        return self.service_unit in self.uninstall_program_files

    @property
    def uninstall_payload_dirs(self) -> Tuple[Path, ...]:
        """Directories that only hold those files; removed when empty."""
        if self.package_managed:
            return (self.service_dropin.parent,)
        return (self.loader_wrapper.parent, self.service_dropin.parent)

    @property
    def uninstall_installer_files(self) -> Tuple[Path, ...]:
        """The installed loha-install, removed after the runtime directory."""
        return () if self.package_managed else (self.installer_wrapper,)

    @property
    def uninstall_last_dirs(self) -> Tuple[Path, ...]:
        """What loha-install runs from, so removed last."""
        return () if self.package_managed else (self.share_dir, self.package_root)

    @property
    def package_root(self) -> Path:
        return self.prefix / "lib" / "loha-port-forwarder"

    @property
    def share_dir(self) -> Path:
        return self.prefix / "share" / "loha"

    @property
    def locale_dir(self) -> Path:
        return self.share_dir / "locales"

    @property
    def keys_dir(self) -> Path:
        """The release keys, which release/verify/get.txt and verify-tag.txt read by default.

        The package keeps them under its own name, as Debian packages keep
        keyrings in /usr/share; a source install keeps them in its share
        directory, so its uninstall removes them with that directory.
        """
        if self.package_managed:
            return self.prefix / "share" / "loha-port-forwarder" / "keys"
        return self.share_dir / "keys"

    @property
    def debug_ruleset_file(self) -> Path:
        return self.run_dir / "loha_debug.nft"

    @property
    def lock_dir(self) -> Path:
        """Independent from the runtime directory.

        All ``etc_dir`` values with the same parent intentionally use this one
        private sibling.  That conservatively serializes independent test or
        instance trees instead of allowing two control writers to bypass a
        shared management root.
        """
        return self.etc_dir.parent / LOCK_DIRECTORY_NAME

    @property
    def control_lock_file(self) -> Path:
        return self.lock_dir / "control.lock"

    @property
    def update_lock_file(self) -> Path:
        return self.lock_dir / "update-check.lock"

    @property
    def capability_diagnosis_file(self) -> Path:
        """What the loader's probe found after nft refused a commit."""
        return self.run_dir / "capability.json"

    @property
    def drop_request_file(self) -> Path:
        """The one pending ``reload --drop-connections`` request, and its outcome once a reconcile ran it."""
        return self.run_dir / "drop-connections.json"

    @property
    def nft_drift_file(self) -> Path:
        """What the last completed reconcile loaded and the drift hash of the table it left."""
        return self.run_dir / "nft_drift.json"

    @property
    def update_state_file(self) -> Path:
        return self.etc_dir / "update_state.json"


@dataclass(frozen=True)
class PortSpec:
    start: int
    end: int

    @property
    def is_range(self) -> bool:
        return self.start != self.end

    @property
    def length(self) -> int:
        return self.end - self.start + 1

    @property
    def canonical(self) -> str:
        if self.start == self.end:
            return str(self.start)
        return f"{self.start}-{self.end}"

    def contains(self, other: "PortSpec") -> bool:
        return self.start <= other.start and self.end >= other.end

    def overlaps(self, other: "PortSpec") -> bool:
        return self.start <= other.end and other.start <= self.end


@dataclass(frozen=True)
class BackendRecord:
    name: str
    ip: str


@dataclass(frozen=True)
class PortRecord:
    proto: str
    listen: PortSpec
    destination: str
    destination_port: PortSpec
    # None for a general rule, which applies on every listen address.
    listen_ip: Optional[str] = None

    @property
    def listen_text(self) -> str:
        """The listen column as written in rules.conf."""
        if self.listen_ip is None:
            return self.listen.canonical
        return f"{self.listen_ip}:{self.listen.canonical}"


@dataclass(frozen=True)
class RulesFile:
    backends: Tuple[BackendRecord, ...] = ()
    ports: Tuple[PortRecord, ...] = ()

    def backend_map(self) -> Dict[str, str]:
        return {record.name: record.ip for record in self.backends}


@dataclass(frozen=True)
class CanonicalConfig:
    values: Dict[str, str]

    def get(self, key: str, default: str = "") -> str:
        return self.values.get(key, default)

    def __getitem__(self, key: str) -> str:
        return self.values[key]

    def items(self) -> ItemsView[str, str]:
        return self.values.items()

    def as_dict(self) -> Dict[str, str]:
        return dict(self.values)


@dataclass(frozen=True)
class RenderContext:
    config: CanonicalConfig
    rules: RulesFile
    # Whether the fixed listen mode's entries map a listen address only while
    # it is one of this host's; the loader sets it from the C9 probe.
    listen_local_check: bool = True


@dataclass(frozen=True)
class RenderedRuleset:
    full_ruleset: str
    expected_nft_structure: str

@dataclass(frozen=True)
class DoctorResult:
    level: str
    summary: str
    detail: str = ""
    hint: str = ""
    summary_key: str = ""
    summary_default: str = ""
    detail_key: str = ""
    detail_default: str = ""
    hint_key: str = ""
    hint_default: str = ""
    values: Dict[str, object] = field(default_factory=dict)

    def _render_text(
        self,
        *,
        key: str,
        default: str,
        fallback: str,
        translate: Optional[Callable[[str, str], str]] = None,
    ) -> str:
        template = default or fallback
        if key and translate is not None:
            template = translate(key, template)
        if not self.values:
            return template
        return template.format(**self.values)

    def render_summary(self, translate: Optional[Callable[[str, str], str]] = None) -> str:
        return self._render_text(
            key=self.summary_key,
            default=self.summary_default,
            fallback=self.summary,
            translate=translate,
        )

    def render_detail(self, translate: Optional[Callable[[str, str], str]] = None) -> str:
        return self._render_text(
            key=self.detail_key,
            default=self.detail_default,
            fallback=self.detail,
            translate=translate,
        )

    def render_hint(self, translate: Optional[Callable[[str, str], str]] = None) -> str:
        return self._render_text(
            key=self.hint_key,
            default=self.hint_default,
            fallback=self.hint,
            translate=translate,
        )


def doctor_result(
    level: str,
    summary_key: str,
    summary_default: str,
    *,
    detail: str = "",
    detail_key: str = "",
    detail_default: str = "",
    hint_key: str = "",
    hint_default: str = "",
    **values: object,
) -> DoctorResult:
    return DoctorResult(
        level=level,
        summary=summary_default.format(**values),
        detail=detail_default.format(**values) if detail_default else detail,
        hint=hint_default.format(**values) if hint_default else "",
        summary_key=summary_key,
        summary_default=summary_default,
        detail_key=detail_key,
        detail_default=detail_default,
        hint_key=hint_key,
        hint_default=hint_default,
        values=dict(values),
    )


@dataclass(frozen=True)
class PrecheckResult:
    level: str
    message_key: str
    default_message: str
    values: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class LocalizedMessage:
    message_key: str
    default_message: str
    values: Dict[str, object] = field(default_factory=dict)

    def render(self, translate: Optional[Callable[[str, str], str]] = None) -> str:
        template = self.default_message if translate is None else translate(self.message_key, self.default_message)
        return template.format(**self.values)


@dataclass(frozen=True)
class InstallStepResult:
    ok: bool
    error: Optional[LocalizedMessage] = None

    def failure_message(self) -> LocalizedMessage:
        # A failed step without a message must not be reported as an empty
        # error; stop instead.
        if self.error is None:
            raise LohaError("install step failed without an error message")
        return self.error


@dataclass(frozen=True)
class WizardOutcome:
    config: CanonicalConfig
    advanced_checked: bool = False
    persist_notices: Tuple[LocalizedMessage, ...] = ()


@dataclass(frozen=True)
class HistoryEntry:
    path: Path
    created_at_epoch: int
    source: str
    reason: str
    config_hash: str
    rules_hash: str


@dataclass(frozen=True)
class RollbackOutcome:
    entry: HistoryEntry
    apply_message: str = ""
    rescue_dir: Optional[Path] = None
    restored_from: str = "snapshot"
    # The saved configuration and rules pair before the rollback, and the one restored.
    previous_texts: Tuple[str, str] = ("", "")
    restored_texts: Tuple[str, str] = ("", "")


@dataclass(frozen=True)
class DesiredStateSnapshot:
    config: CanonicalConfig
    rules: RulesFile
    config_text: str
    rules_text: str


@dataclass(frozen=True)
class ControlPlaneStatus:
    # SYNCED or UNSYNCED, judged afresh by every status query.
    sync_status: str = UNSYNCED
    # Why it is not synced; emitted as sync_reason.
    sync_reason: str = ""
    # Whether the table the last completed reconcile loaded maps a listen
    # address only while it is on this host; None without a drift record.
    listen_local_check: Optional[bool] = None


@dataclass(frozen=True)
class ConfigUpdateResult:
    config: CanonicalConfig
    notices: Tuple[LocalizedMessage, ...] = ()


@dataclass(frozen=True)
class UpdateSettings:
    auto_enabled: bool
    fallback_url: str = ""


@dataclass(frozen=True)
class UpdateState:
    current_version: str = ""
    checked_at_epoch: int = 0
    source: str = ""
    repo_status: str = "unknown"
    latest_version: str = ""
    latest_tag: str = ""
    published_at: str = ""
    release_notes_url: str = ""
    update_available: bool = False
    error_code: str = ""
    error_message: str = ""


@dataclass(frozen=True)
class RPFilterStatusReport:
    configured_mode: str
    target_ifaces: Tuple[str, ...]
    expected_file_content: str
    file_present: bool
    file_matches_expected: bool
    file_mode: str
    runtime_ip_forward: str
    runtime_default_value: str
    runtime_all_value: str
    runtime_iface_values: Dict[str, str] = field(default_factory=dict)
    # Keep the original positional fields above stable for external callers.
    runtime_mode: str = "system"
    runtime_state: str = "unknown"
    runtime_target_effective_values: Dict[str, str] = field(default_factory=dict)
    runtime_target_state: str = "unknown"
    runtime_unmanaged_values: Dict[str, str] = field(default_factory=dict)
    runtime_unmanaged_state: str = "unknown"
    file_read_error: str = ""
    runtime_read_errors: Dict[str, str] = field(default_factory=dict)
    runtime_interface_enumeration_error: str = ""
    runtime_missing_values: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ConntrackStatusReport:
    configured_mode: str
    expected_max: int
    expected_buckets: int
    expected_sysctl_content: str
    expected_modprobe_content: str
    sysctl_file_present: bool
    modprobe_file_present: bool
    sysctl_matches_expected: bool
    modprobe_matches_expected: bool
    runtime_max: str
    runtime_buckets: str
    runtime_state: str
    sysctl_read_error: str = ""
    modprobe_read_error: str = ""
    runtime_read_errors: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class MenuOption:
    token: str
    label: str
    value: str
    recommended: bool = False


@dataclass(frozen=True)
class StepDefinition:
    step_id: str
    config_key: str
    title: str
    description: str
    input_kind: str
    options: Tuple[MenuOption, ...] = ()
    visible_when: Tuple[Tuple[str, Sequence[str]], ...] = ()
    default_from: Optional[str] = None


@dataclass(frozen=True)
class LocaleCatalog:
    locale: str
    fallback: str
    messages: Dict[str, str]
    display_name: str = ""
    glossary: Dict[str, str] = field(default_factory=dict)
    literal_tokens: Tuple[str, ...] = ()
    required_terms: Dict[str, str] = field(default_factory=dict)
    forbidden_substrings: Tuple[str, ...] = ()
