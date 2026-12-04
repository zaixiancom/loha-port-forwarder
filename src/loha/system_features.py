import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .config import external_interface
from .constants import CONNTRACK_PROFILE_SPECS
from .models import CanonicalConfig, DoctorResult, Paths, doctor_result
from .secure_fs import with_marker
from .system import SystemAdapter


SysctlKey = Tuple[str, ...]


@dataclass(frozen=True)
class SysctlTarget:
    key: SysctlKey
    value: str


@dataclass(frozen=True)
class SysctlPolicy:
    """One source of truth for sysctl ownership and observations."""

    owned_targets: Tuple[SysctlTarget, ...]
    observation_keys: Tuple[SysctlKey, ...]
    file_payloads: Tuple[SysctlTarget, ...]


def _sysctl_key(*parts: str) -> SysctlKey:
    return tuple(parts)


IP_FORWARD_KEY = _sysctl_key("net", "ipv4", "ip_forward")
ALL_RP_FILTER_KEY = _sysctl_key("net", "ipv4", "conf", "all", "rp_filter")
CONNTRACK_MAX_KEY = _sysctl_key("net", "netfilter", "nf_conntrack_max")
CONNTRACK_BUCKETS_KEY = _sysctl_key("net", "netfilter", "nf_conntrack_buckets")
CONNTRACK_COUNT_KEY = _sysctl_key("net", "netfilter", "nf_conntrack_count")

RP_FILTER_POLICY_CONFIG_KEYS = frozenset({"EXTERNAL_IFS", "LAN_IFS", "RP_FILTER_MODE"})
CONNTRACK_POLICY_CONFIG_KEYS = frozenset({"CONNTRACK_MODE", "CONNTRACK_TARGET_MAX"})
SYSCTL_POLICY_CONFIG_KEYS = RP_FILTER_POLICY_CONFIG_KEYS | CONNTRACK_POLICY_CONFIG_KEYS


def rp_filter_key(interface: str) -> SysctlKey:
    """Keep an interface containing dots as one structured path segment."""

    return _sysctl_key("net", "ipv4", "conf", interface, "rp_filter")


def _is_dotted_interface_key(key: SysctlKey) -> bool:
    return (
        len(key) == 5
        and key[:3] == ("net", "ipv4", "conf")
        and key[-1] == "rp_filter"
        and "." in key[3]
    )


def sysctl_key_to_file_name(key: SysctlKey) -> str:
    """Encode dotted interface keys with slash notation for sysctl.d."""

    if _is_dotted_interface_key(key):
        return "/".join(key)
    return ".".join(key)


def sysctl_key_to_runtime_name(key: SysctlKey) -> str:
    """Encode the same structured key for sysctl readback."""

    return sysctl_key_to_file_name(key)


def parse_sysctl_key_name(name: str) -> SysctlKey:
    """Decode names using systemd sysctl.d's first-separator rule.

    Slash-first spellings preserve later dots and slashes. Dot-first spellings
    interchange dots and slashes before splitting, so dotted VLAN interface
    names have one unambiguous structured representation.
    """

    value = str(name).strip()
    if not value:
        raise ValueError("sysctl key is empty")
    first_dot = value.find(".")
    first_slash = value.find("/")
    if first_dot < 0 and first_slash < 0:
        return (value,)
    first_separator = (
        "."
        if first_dot >= 0 and (first_slash < 0 or first_dot < first_slash)
        else "/"
    )
    if first_separator == ".":
        value = value.translate(str.maketrans("./", "/."))
    parts = tuple(value.split("/"))
    if any(not part for part in parts):
        raise ValueError(f"invalid sysctl key: {name}")
    return parts


def _ordered_targets(targets: Iterable[SysctlTarget]) -> Tuple[SysctlTarget, ...]:
    seen = set()
    result = []
    for target in targets:
        if target.key in seen:
            raise ValueError(f"duplicate sysctl target: {target.key!r}")
        seen.add(target.key)
        result.append(target)
    return tuple(result)


def rp_filter_target_ifaces(config: CanonicalConfig) -> Tuple[str, ...]:
    values = []
    seen = set()
    for name in [external_interface(config), *[item for item in config["LAN_IFS"].split(",") if item]]:
        if name and name not in seen:
            seen.add(name)
            values.append(name)
    return tuple(values)


def build_sysctl_policy(config: CanonicalConfig) -> SysctlPolicy:
    """Derive owned targets, observation dependencies, and file payloads."""

    owned = [SysctlTarget(IP_FORWARD_KEY, "1")]
    observations = [IP_FORWARD_KEY]
    if config["RP_FILTER_MODE"] == "loose_scoped":
        iface_targets = tuple(
            SysctlTarget(rp_filter_key(iface), "2") for iface in rp_filter_target_ifaces(config)
        )
        # all is observed to calculate the effective interface value; that
        # observation does not make all an owned target.
        observations.append(ALL_RP_FILTER_KEY)
        owned.extend(iface_targets)
        observations.extend(target.key for target in iface_targets)
    if config["CONNTRACK_MODE"] != "system":
        target_max, buckets = conntrack_effective_target(config)
        owned.extend(
            [
                SysctlTarget(_sysctl_key("net", "netfilter", "nf_conntrack_max"), str(target_max)),
                SysctlTarget(_sysctl_key("net", "netfilter", "nf_conntrack_buckets"), str(buckets)),
            ]
        )
    owned_targets = _ordered_targets(owned)
    observation_keys = tuple(dict.fromkeys(observations + [target.key for target in owned_targets]))
    return SysctlPolicy(
        owned_targets=owned_targets,
        observation_keys=observation_keys,
        # Forwarding is never persisted: a boot-time file would turn it on
        # before LOHA's rules exist.  The loader sets it after they verify.
        file_payloads=tuple(target for target in owned_targets if target.key != IP_FORWARD_KEY),
    )


def _render_sysctl_targets(targets: Iterable[SysctlTarget]) -> str:
    lines = [f"{sysctl_key_to_file_name(target.key)} = {target.value}" for target in targets]
    return "\n".join(lines) + "\n" if lines else ""


def system_feature_file_paths(paths: Paths) -> Dict[str, Path]:
    return {
        "forwarding_sysctl": paths.forwarding_sysctl,
        "conntrack_sysctl": paths.conntrack_sysctl,
        "conntrack_modprobe": paths.conntrack_modprobe,
    }


def system_feature_file_payloads(
    config: CanonicalConfig,
    *,
    policy: Optional[SysctlPolicy] = None,
) -> Dict[str, str]:
    """Render every installer/runtime sysctl artifact from one policy."""

    policy = policy or build_sysctl_policy(config)
    forwarding_targets = tuple(
        target for target in policy.file_payloads
        if target.key[:3] == ("net", "ipv4", "conf")
    )
    conntrack_targets = tuple(
        target for target in policy.file_payloads
        if target.key[:2] == ("net", "netfilter")
    )
    conntrack_content = _render_sysctl_targets(conntrack_targets) if conntrack_targets else ""
    if conntrack_targets:
        buckets = next(
            target.value for target in conntrack_targets if target.key == CONNTRACK_BUCKETS_KEY
        )
        modprobe_content = "\n".join(
            [
                "# Managed by LOHA - Persist conntrack hashsize on module load",
                f"options nf_conntrack hashsize={buckets}",
            ]
        ) + "\n"
    else:
        modprobe_content = ""
    payloads = {
        "forwarding_sysctl": _render_sysctl_targets(forwarding_targets),
        "conntrack_sysctl": conntrack_content,
        "conntrack_modprobe": modprobe_content,
    }
    # An empty payload means the file is removed; every written one carries
    # the line that marks it as LOHA's.
    return {name: with_marker(text) if text else "" for name, text in payloads.items()}


def sysctl_policy_file_names_for_changed_keys(
    changed_keys: Iterable[str],
) -> Tuple[str, ...]:
    """Select the policy artifacts affected by config inputs."""

    keys = set(changed_keys)
    names = []
    if keys & RP_FILTER_POLICY_CONFIG_KEYS:
        names.append("forwarding_sysctl")
    if keys & CONNTRACK_POLICY_CONFIG_KEYS:
        names.extend(("conntrack_sysctl", "conntrack_modprobe"))
    return tuple(names)


def sysctl_policy_target_value(config: CanonicalConfig, key: SysctlKey) -> Optional[str]:
    return next(
        (target.value for target in build_sysctl_policy(config).owned_targets if target.key == key),
        None,
    )


def render_forwarding_sysctl_content(config: CanonicalConfig) -> str:
    return system_feature_file_payloads(config)["forwarding_sysctl"]


def conntrack_effective_target(config: CanonicalConfig) -> Tuple[int, int]:
    mode = config["CONNTRACK_MODE"]
    if mode in CONNTRACK_PROFILE_SPECS:
        spec = CONNTRACK_PROFILE_SPECS[mode]
        return spec["target_max"], spec["buckets"]
    if mode == "custom":
        target = int(config["CONNTRACK_TARGET_MAX"])
        # Each connection contributes two directional hash entries. Keep the
        # average load at capacity <= 8, with a power-of-two bucket count.
        minimum_buckets = max(1024, (target + 3) // 4)
        return target, 1 << (minimum_buckets - 1).bit_length()
    return 0, 0


def render_conntrack_sysctl_content(config: CanonicalConfig) -> str:
    return system_feature_file_payloads(config)["conntrack_sysctl"]


def render_conntrack_modprobe_content(config: CanonicalConfig) -> str:
    return system_feature_file_payloads(config)["conntrack_modprobe"]


# The sysctl.d files among the tuning files.  The modprobe file is read only
# when nf_conntrack loads, so changing it runs no sysctl command.
SYSCTL_FILE_NAMES = frozenset({"forwarding_sysctl", "conntrack_sysctl"})


@dataclass(frozen=True)
class TuningFileChanges:
    """The sysctl files one apply wrote, and whether it removed one; the caller loads them accordingly."""

    written_sysctl: Tuple[Path, ...]
    removed_sysctl: bool


def apply_tuning_files(
    paths: Paths,
    config: CanonicalConfig,
    names: Iterable[str],
    *,
    adapter: SystemAdapter,
    write_text: Callable[[Path, str], None],
    remove_path: Callable[[Path], None],
) -> TuningFileChanges:
    """Give each named tuning file the content ``config`` implies, and report the sysctl files that changed.

    A file that already has that content is not rewritten, so the caller can
    leave the kernel alone when nothing changed.
    """

    payloads = system_feature_file_payloads(config)
    targets = system_feature_file_paths(paths)
    written = []
    removed = False
    for name in names:
        path, content = targets[name], payloads[name]
        if content:
            if observe_optional_text(adapter, path)[0] == content:
                continue
            write_text(path, content)
            if name in SYSCTL_FILE_NAMES:
                written.append(path)
        elif os.path.lexists(path):
            remove_path(path)
            removed = removed or name in SYSCTL_FILE_NAMES
    return TuningFileChanges(tuple(written), removed)


def _parse_sysctl_lines(text: str) -> List[Tuple[str, str]]:
    pairs = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        pairs.append((key.strip(), value.strip()))
    return pairs


def parse_sysctl_text(text: str) -> Dict[str, str]:
    return dict(_parse_sysctl_lines(text))


# Where `sysctl -e --system` reads its configuration, in the order it applies it.
SYSCTL_CONFIG_LOCATIONS = (
    Path("/etc/sysctl.d"),
    Path("/run/sysctl.d"),
    Path("/usr/local/lib/sysctl.d"),
    Path("/usr/lib/sysctl.d"),
    Path("/lib/sysctl.d"),
    Path("/etc/sysctl.conf"),
)


def files_disabling_ip_forward(adapter: SystemAdapter) -> Tuple[str, ...]:
    """Name the sysctl files that set net.ipv4.ip_forward to anything but 1.

    The `sysctl -e --system` LOHA runs after removing one of its own sysctl
    files applies them and turns forwarding off until the loader turns it
    back on.  This is a hint, not a model of
    sysctl.d: a file shadowed by a same-named one elsewhere is still named,
    and a file that cannot be read is skipped, since doctor reports the
    resulting runtime value separately.
    """

    found = []
    seen_dirs = set()
    for location in SYSCTL_CONFIG_LOCATIONS:
        try:
            if location.is_dir():
                real = os.path.realpath(location)
                if real in seen_dirs:  # /lib is often a link to /usr/lib
                    continue
                seen_dirs.add(real)
                candidates = sorted(location.glob("*.conf"))
            else:
                candidates = [location]
        except OSError:
            continue
        for path in candidates:
            text, _error, _missing = observe_optional_text(adapter, path)
            # The last assignment wins, whichever spelling it uses.
            final = None
            for key, value in _parse_sysctl_lines(text):
                if key.lstrip("-").replace("/", ".") == "net.ipv4.ip_forward":
                    final = value
            if final is not None and final != "1":
                found.append(str(path))
    return tuple(found)


# These reads cover sysctl and modprobe files and /proc values, all a few
# kilobytes at most. Some sit in directories another user's group may be able
# to write, such as /usr/local/lib/sysctl.d, so a planted huge file must not
# exhaust memory: past this length a file counts as unreadable.
SYSTEM_FILE_MAX_CHARS = 1 << 20


def observe_optional_text(adapter: SystemAdapter, path: Path) -> Tuple[str, str, bool]:
    try:
        path_stat = path.lstat()
    except FileNotFoundError:
        return "", "", True
    except OSError as exc:
        return "", f"{type(exc).__name__}: {exc}", False
    if not stat.S_ISREG(path_stat.st_mode):
        return "", f"refusing non-regular file: {path}", False
    try:
        text, opened_identity = adapter.read_text_stable_with_identity(path, max_chars=SYSTEM_FILE_MAX_CHARS)
        initial_identity = (path_stat.st_dev, path_stat.st_ino)
        if opened_identity != initial_identity:
            raise OSError(f"file changed during read: {path}")
        final_stat = path.lstat()
        if (
            (final_stat.st_dev, final_stat.st_ino) != initial_identity
            or final_stat.st_size != path_stat.st_size
            or final_stat.st_mtime_ns != path_stat.st_mtime_ns
            or final_stat.st_ctime_ns != path_stat.st_ctime_ns
        ):
            raise OSError(f"file changed during read: {path}")
        if not text.strip():
            return "", "", True
        return text, "", False
    # The adapter raises OSError for anything wrong with the file itself, and
    # a file that is not UTF-8 fails to decode; both make it unreadable.  Any
    # other exception is a bug and must not be reported as a file problem.
    except (OSError, UnicodeDecodeError) as exc:
        return "", f"{type(exc).__name__}: {exc}", False


def ip_forward_override_results(paths: Sequence[str]) -> List[DoctorResult]:
    return [
        doctor_result(
            "warn",
            "doctor.runtime_sysctl.ip_forward_disabled_by_file",
            "Runtime sysctl check: {path} sets net.ipv4.ip_forward to a value other than 1; "
            "when LOHA removes one of its sysctl files, such as when a tuning mode returns to system, "
            "the `sysctl -e --system` it runs turns forwarding off until a start or reload turns it back on",
            path=path,
        )
        for path in paths
    ]
