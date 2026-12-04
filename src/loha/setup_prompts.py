"""The questions of first-time configuration: language, prechecks, starting configuration, wizard and summary.

Nothing here writes to the host.
"""

import errno
import os
import stat
import sys
from pathlib import Path
from typing import Callable, Dict, Mapping, NamedTuple, Optional, Sequence, Tuple

from .capability import require_dynamic_capability
from .config_access import load_management_config, normalize_management_state, parse_management_config_text
from .config import external_interface, listen_addresses, merge_cidrs, normalize_mapping, recommended_config
from .constants import DEFAULT_LOCALE, MAPPING_HINT_THRESHOLD
from .exceptions import (
    ConfigValidationError,
    LohaError,
)
from .i18n import (
    CatalogManager,
    RuntimeI18N,
    build_runtime_i18n,
    configured_locale,
    pick_locale,
    render_localized_messages,
    resolve_locale_directory,
    runtime_template,
    runtime_translate as _t,
    select_locale_interactive,
)
from .input_parsing import read_answer
from .models import (
    CanonicalConfig,
    LocaleCatalog,
    LocalizedMessage,
    MenuOption,
    Paths,
    RulesFile,
)
from .runtime_binding import missing_listen_ips, sync_runtime_binding_state, sync_toggle_shortcut_state
from .precheck import count_level, has_failures, run_install_prechecks
from .rules import exposure_summary_lines, mapping_count
from .secure_fs import require_trusted_path
from .system import SystemAdapter
from .wizard import run_config_wizard_flow
from .wizard_prompts import prompt_menu_single
from .wizard_summary import prompt_summary_action


def _stdin_supports_interaction() -> bool:
    stream = sys.stdin
    if stream is None or not hasattr(stream, "isatty"):
        return False
    try:
        return bool(stream.isatty())
    except OSError:
        return False


def _reconnect_stdin_to_tty() -> bool:
    try:
        tty_stream = open("/dev/tty", "r", encoding=getattr(sys.stdin, "encoding", None) or "utf-8", errors="replace")
    except OSError:
        return False
    sys.stdin = tty_stream
    return True


def prepare_interactive_stdin(*, non_interactive: bool, runtime: RuntimeI18N) -> None:
    if non_interactive or _stdin_supports_interaction():
        return
    if _reconnect_stdin_to_tty():
        return
    raise LohaError(
        _t(
            runtime,
            "common.interactive_stdin_required",
            "Interactive prompts require a terminal for input. Re-run this command from a terminal, or add --non-interactive.",
        )
    )


# A management config is a few kilobytes; reading at most this much keeps a
# wrong path, such as a disk image or a growing log, from filling memory.
CONFIG_OPTION_MAX_BYTES = 1 << 20


def read_config_option(path: Path, *, owner: int) -> Dict[str, str]:
    """Read the --config file that root adopts as the starting configuration.

    Root installs whatever this file says, so another local user must not be
    able to change it: it has to be a regular file owned by root (the installer
    only runs as root) and not writable by group or others, in a directory only
    root can change, and not a symbolic link, which another user could point
    elsewhere after the check. The checks run on the open descriptor, so the
    file read is the file checked. O_NONBLOCK keeps a FIFO from blocking the
    open; it then fails the regular-file check.
    """

    require_trusted_path(path.parent, owner=owner)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConfigValidationError(f"refusing --config {path}: it is a symbolic link") from exc
        raise ConfigValidationError(f"cannot read --config {path}: {exc.strerror}") from exc
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise ConfigValidationError(
                f"refusing --config {path}: it must be a regular file owned by root and not writable by group or others"
            )
        data = stream.read(CONFIG_OPTION_MAX_BYTES + 1)
    if len(data) > CONFIG_OPTION_MAX_BYTES:
        raise ConfigValidationError(f"refusing --config {path}: it is larger than {CONFIG_OPTION_MAX_BYTES} bytes")
    try:
        return parse_management_config_text(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ConfigValidationError(f"cannot read --config {path}: it is not UTF-8 text") from exc


def catalog_i18n(locale_dir: Path, *, requested_locale: str = "") -> RuntimeI18N:
    """The message catalogs, or the built-in English messages when their directory is gone.

    The uninstall removes the catalogs only after loha-install, so the
    installed command normally finds them, and the install prechecks refuse
    a source without them.  This is a second safeguard for a host where the
    directory is gone anyway, such as one partly cleaned up by hand: the
    uninstall still runs, in English.  A catalog that is present but broken
    still fails.
    """

    if locale_dir.is_dir():
        return build_runtime_i18n(locale_dir, requested_locale=requested_locale)
    english = LocaleCatalog(locale=DEFAULT_LOCALE, fallback=DEFAULT_LOCALE, messages={})
    return RuntimeI18N(
        manager=CatalogManager({DEFAULT_LOCALE: english}, default_locale=DEFAULT_LOCALE),
        catalogs={DEFAULT_LOCALE: english},
        locale=DEFAULT_LOCALE,
    )


def setup_i18n(
    paths: Paths,
    *,
    non_interactive: bool,
    config_option: Optional[Mapping[str, str]] = None,
    input_func: Callable[[str], str] = read_answer,
) -> RuntimeI18N:
    locale_dir = resolve_locale_directory(paths)
    if config_option is not None:
        requested = config_option.get("LOCALE", "")
    else:
        requested = configured_locale(paths.loha_conf)
    runtime = catalog_i18n(locale_dir, requested_locale=requested)
    if non_interactive:
        return runtime
    selected = select_locale_interactive(
        runtime,
        recommended_locale=pick_locale(runtime.catalogs, runtime.locale, runtime.default_locale),
        input_func=input_func,
    )
    if selected == runtime.locale:
        return runtime
    return catalog_i18n(locale_dir, requested_locale=selected)


def _probe_initial_state(base: CanonicalConfig, adapter: SystemAdapter) -> CanonicalConfig:
    state = base.as_dict()
    external_candidates = tuple(item for item in adapter.default_ipv4_ifaces() if item)
    external = external_candidates[0] if external_candidates else ""
    state["EXTERNAL_IFS"] = external

    if external and not state.get("LISTEN_IPS"):
        listen_ips = adapter.global_ipv4s(external)
        if listen_ips:
            state["LISTEN_IPS"] = ",".join(listen_ips)
            state["DEFAULT_SNAT_IP"] = state.get("DEFAULT_SNAT_IP") or listen_ips[0]

    interfaces = tuple(item for item in adapter.list_interfaces() if item and item != "lo")
    if not state.get("LAN_IFS"):
        lan_candidates = tuple(
            candidate
            for candidate in interfaces
            if candidate != external and adapter.ipv4_networks(candidate)
        )
        if lan_candidates:
            state["LAN_IFS"] = lan_candidates[0]
    if state.get("LAN_IFS") and not state.get("LAN_NETS"):
        first_lan = state["LAN_IFS"].split(",", 1)[0].strip()
        lan_nets = adapter.ipv4_networks(first_lan)
        if lan_nets:
            state["LAN_NETS"] = ",".join(merge_cidrs(lan_nets))

    return CanonicalConfig(state)


def _select_import_path(
    paths: Paths,
    *,
    non_interactive: bool,
    i18n: RuntimeI18N,
    input_func: Callable[[str], str] = read_answer,
) -> Optional[Path]:
    system_config = paths.loha_conf
    if not system_config.exists():
        return None
    if non_interactive:
        return system_config
    selection = prompt_menu_single(
        _t(i18n, "install.import.title", "Import Existing Configuration"),
        _t(i18n, "install.import.description", "Choose which existing configuration to start from."),
        (
            MenuOption(
                "1",
                _t(i18n, "install.import.option.system", "Installed loha.conf: {path}", path=system_config),
                "1",
            ),
            MenuOption("0", _t(i18n, "install.import.fresh", "Start from recommended defaults"), "0"),
        ),
        default_value="1",
        input_func=input_func,
        i18n=i18n,
        allow_cancel=False,
        prompt_key="install.import.prompt_default",
        prompt_default="Choice (press Enter for {default_token})",
    )
    return None if selection == "0" else system_config


def choose_initial_config(
    paths: Paths,
    *,
    non_interactive: bool,
    adapter: SystemAdapter,
    i18n: RuntimeI18N,
    config_option: Optional[Mapping[str, str]] = None,
    input_func: Callable[[str], str] = read_answer,
) -> CanonicalConfig:
    """Start from --config when given, else from the installed loha.conf or detection."""

    loaded: Optional[CanonicalConfig] = None
    # The notices are not shown here; resolve_config warns about the final addresses.
    if config_option is not None:
        loaded, _notices = normalize_management_state(config_option, adapter, local_check=None)
    else:
        selected = _select_import_path(
            paths,
            non_interactive=non_interactive,
            i18n=i18n,
            input_func=input_func,
        )
        if selected is not None:
            loaded, _notices = load_management_config(selected, adapter, local_check=None)
    if loaded is None:
        loaded = _probe_initial_state(recommended_config(), adapter)
    state = loaded.as_dict()
    state["LOCALE"] = i18n.locale
    return CanonicalConfig(state)


def resolve_config(
    *,
    non_interactive: bool,
    adapter: SystemAdapter,
    i18n: RuntimeI18N,
    initial: CanonicalConfig,
    initial_stage: str,
    input_func: Callable[[str], str] = read_answer,
    probe_dynamic: bool = True,
    local_check: Optional[bool],
) -> Tuple[CanonicalConfig, bool, Tuple[LocalizedMessage, ...]]:
    """The configuration to install; ``probe_dynamic`` False, for a dry run, skips the dynamic mode's capability probe.

    ``local_check`` is the drift record's, for the warning about a listen address not on this host.
    """
    if non_interactive:
        state = initial.as_dict()
        state = sync_toggle_shortcut_state(state)
        state, notices = sync_runtime_binding_state(state, adapter, local_check=local_check, only_if_shortcuts=True)
        try:
            config = normalize_mapping(state, materialize_defaults=True)
        except ConfigValidationError as exc:
            if not state.get("LAN_IFS") or not state.get("LAN_NETS"):
                raise ConfigValidationError(
                    _t(
                        i18n,
                        "install.config.lan_required",
                        "Non-interactive configuration requires LAN_IFS and LAN_NETS when no "
                        "eligible IPv4 interface outside the selected external side can be detected. "
                        "Provide explicit LAN_IFS and LAN_NETS in loha.conf, or run the command "
                        "interactively.",
                    )
                ) from exc
            raise
        if probe_dynamic and listen_addresses(config) is None:
            require_dynamic_capability(adapter, config)
        # The shortcuts are resolved only when given, but the final addresses are always checked, and
        # with no summary to show them the notices are printed here, as the summary would.
        notices += tuple(
            notice for notice in missing_listen_ips(config.as_dict(), adapter, local_check)[1] if notice not in notices
        )
        for line in render_localized_messages(notices, i18n):
            print(line)
        return config, False, notices
    outcome = run_config_wizard_flow(
        adapter,
        initial=initial,
        input_func=input_func,
        i18n=i18n,
        initial_stage=initial_stage,
        show_summary=False,
        surface="installer",
        probe_dynamic=probe_dynamic,
        local_check=local_check,
    )
    state = outcome.config.as_dict()
    state["LOCALE"] = i18n.locale
    return normalize_mapping(state), outcome.advanced_checked, outcome.persist_notices


def _mapping_hint_lines(i18n: RuntimeI18N, rules: RulesFile) -> Tuple[str, ...]:
    count = mapping_count(rules.ports)
    if count <= MAPPING_HINT_THRESHOLD:
        return ()
    return (
        _t(
            i18n,
            "install.summary.fields.mapping_hint",
            "{count} port mappings, above the recommended {threshold}: reload and status may be slow on low-end hosts",
            count=f"{count:,}",
            threshold=f"{MAPPING_HINT_THRESHOLD:,}",
        ),
    )


def confirm_summary(
    config: CanonicalConfig,
    i18n: RuntimeI18N,
    *,
    rules: RulesFile,
    advanced_checked: bool,
    persist_notices: Sequence[LocalizedMessage] = (),
    input_func: Callable[[str], str] = read_answer,
    installing: bool = True,
) -> str:
    wording = _INSTALL_WORDING if installing else _SETUP_WORDING
    return prompt_summary_action(
        config,
        advanced_checked=advanced_checked,
        i18n=i18n,
        input_func=input_func,
        footer_lines=render_localized_messages(tuple(persist_notices), i18n)
        + (f"{_t(i18n, 'install.summary.fields.locale', 'Language')}: {i18n.locale_name()}",)
        + (_t(i18n, "install.summary.fields.exposure", "Open ports by listen address"),)
        + tuple(
            f"  {line}"
            for line in exposure_summary_lines(
                rules,
                listen_addresses(config),
                external_interface(config),
                translate=lambda key, default: runtime_template(i18n, key, default),
            )
        )
        + _mapping_hint_lines(i18n, rules),
        title_key=f"{wording.prefix}.summary.title",
        title_default=wording.summary_title,
        description_key=f"{wording.prefix}.summary.description",
        description_default=wording.summary_description,
        option_key_prefix=f"{wording.prefix}.summary.options",
        confirm_default=wording.confirm,
    )


class _Wording(NamedTuple):
    """The texts that say which command is running: loha-install or loha setup."""

    prefix: str
    precheck_title: str
    summary_title: str
    summary_description: str
    confirm: str
    cancelled: str


_INSTALL_WORDING = _Wording(
    "install",
    "Install Prechecks",
    "Install Summary",
    "Review the planned installation and choose how to proceed.",
    "Confirm and install",
    "Installation was cancelled before applying changes.",
)


_SETUP_WORDING = _Wording(
    "setup",
    "Setup Prechecks",
    "Setup Summary",
    "Review the planned configuration and choose how to proceed.",
    "Confirm and apply",
    "Setup was cancelled before applying changes.",
)


def run_prechecks(
    adapter: SystemAdapter,
    *,
    paths: Paths,
    i18n: RuntimeI18N,
    non_interactive: bool,
    dry_run: bool,
    assets: Sequence[Tuple[str, Path]],
    installing: bool,
    input_func: Callable[[str], str] = read_answer,
    # Fail closed: a caller that does not pass the entry point's root state is treated as not root.
    is_root: bool = False,
) -> bool:
    wording = _INSTALL_WORDING if installing else _SETUP_WORDING
    results = run_install_prechecks(
        adapter,
        # Unused: the assets to check are always given.
        repo_root=paths.package_root,
        asset_paths=assets,
        is_root=is_root,
        dry_run=dry_run,
        other_install=paths.other_install_markers,
    )
    print()
    print(_t(i18n, f"{wording.prefix}.precheck.title", wording.precheck_title))
    for result in results:
        message = i18n.t(result.message_key, result.default_message, **result.values)
        level = _t(i18n, f"doctor.level.{result.level}", result.level.upper())
        print(f"  [{level}] {message}")
    fail_count = count_level(results, "fail")
    warn_count = count_level(results, "warn")
    if has_failures(results):
        print(_t(i18n, "install.precheck.fail_summary", "Prechecks failed: {count}", count=fail_count))
        if not non_interactive:
            input_func(_t(i18n, "install.precheck.exit_prompt", "Press Enter to exit") + ": ")
        return False
    if warn_count:
        print(_t(i18n, "install.precheck.warn_summary", "Prechecks completed with {count} warning(s)", count=warn_count))
    else:
        print(_t(i18n, "install.precheck.all_pass", "All prechecks passed."))
    return True


def cancelled_text(i18n: RuntimeI18N, *, installing: bool) -> str:
    """What to print when the administrator cancels before anything was applied."""

    wording = _INSTALL_WORDING if installing else _SETUP_WORDING
    return _t(i18n, f"{wording.prefix}.cancelled", wording.cancelled)
