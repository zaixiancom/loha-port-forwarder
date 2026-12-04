from __future__ import annotations

import argparse
import io
import sys
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any, Optional, Sequence, TypeVar, cast

from .constants import CONFIG_KEYS, CONNTRACK_PROFILE_SPECS
from .environment import RuntimeEnvironment
from .exceptions import ConfigValueError, ConnectionsError, DroppedButUnverifiedError, PrivilegeError
from .history import REGULAR_SNAPSHOT_LIMIT
from .i18n import (
    RuntimeI18N,
    build_runtime_i18n,
    build_runtime_i18n_for_paths,
    runtime_translate as _t,
    resolve_locale_directory,
)
from .input_parsing import is_ascii_digits
from .models import Paths
from .privilege import require_root
from .setup import cmd_setup
from .cli_protocol import (
    EXIT_CODE_CANCELLED,
    EXIT_CODE_USAGE_OR_SYNTAX,
    _EXIT_STATUS_HELP,
    _emit_json,
    _exit_code_for_exception,
    _format_plain_error,
    _json_error_payload,
    _json_result_payload,
)
from .cli_state import command_system_adapter, system_adapter_for_commands
from .cli_views import _json_control_plane_payload_if_available
from .cli_commands import (
    cmd_backend_add,
    cmd_backend_rm,
    cmd_doctor,
    cmd_list,
    cmd_port_add,
    cmd_port_prune,
    cmd_port_rm,
    cmd_reload,
    cmd_rules_render,
    cmd_start,
    cmd_stop,
    cmd_update_check,
    cmd_update_status,
    cmd_version,
)
from .cli_config_commands import (
    cmd_config_get,
    cmd_config_normalize,
    cmd_config_set,
    cmd_config_show,
    cmd_config_wizard,
    cmd_conntrack_profile,
    cmd_conntrack_set,
    cmd_conntrack_status,
    cmd_conntrack_system,
    cmd_rpfilter,
    cmd_rpfilter_status,
    cmd_update_auto,
)
from .cli_history_commands import cmd_config_history, cmd_config_rollback
from .cli_menu import _interactive_menu


class _JsonHelpRequested(Exception):
    def __init__(self, parser: argparse.ArgumentParser) -> None:
        super().__init__()
        self.parser = parser


class _HelpAction(argparse.Action):
    def __init__(
        self,
        option_strings: Sequence[str],
        dest: str = argparse.SUPPRESS,
        default: str = argparse.SUPPRESS,
        **kwargs: Any,
    ) -> None:
        kwargs.setdefault("nargs", 0)
        kwargs.setdefault("help", "show this help message and exit")
        super().__init__(option_strings, dest, default=default, **kwargs)

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: Optional[str] = None,
    ) -> None:
        raise _JsonHelpRequested(parser)


class _CliArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs["add_help"] = False
        super().__init__(*args, **kwargs)
        self.add_argument("-h", "--help", action=_HelpAction)


def _public_runtime_i18n() -> RuntimeI18N:
    """Build i18n without consulting privileged management configuration."""
    return build_runtime_i18n(resolve_locale_directory())


_ParserT = TypeVar("_ParserT", bound=argparse.ArgumentParser)


def _add_check_flag(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--check",
        "--dry-run",
        dest="check",
        action="store_true",
        help="validate and preview the result without writing files, snapshots or sysctl settings",
    )


def _add_json_compat_flag(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="same as the global --json",
    )


def _decimal_integer(text: str) -> int:
    # type=int would also take " 12", "1_000" and other scripts' digits.
    if not is_ascii_digits(text):
        raise argparse.ArgumentTypeError(f"invalid int value: {text!r}")
    return int(text, 10)


def _add_command(group: argparse._SubParsersAction[_ParserT], name: str, text: str) -> _ParserT:
    return group.add_parser(name, help=text, description=text[0].upper() + text[1:] + ".")


def _add_rules_commands(subparsers: argparse._SubParsersAction[_CliArgumentParser]) -> None:
    list_parser = _add_command(
        subparsers,
        "list",
        "show the saved configuration, backends and port rules, and the ports each listen address opens",
    )
    _add_json_compat_flag(list_parser)
    list_parser.set_defaults(func=cmd_list)

    backend = _add_command(subparsers, "backend", "add or remove named backends")
    backend_sub = backend.add_subparsers(dest="subcommand", required=True, help="backend action")
    backend_add = _add_command(backend_sub, "add", "save a name for a backend IPv4 address; for an existing name, change its address")
    _add_check_flag(backend_add)
    _add_json_compat_flag(backend_add)
    backend_add.add_argument(
        "name",
        help="backend name: a letter, then letters, digits or _; case does not matter and it is saved in upper case",
    )
    backend_add.add_argument("ip", help="backend IPv4 address")
    backend_add.set_defaults(func=cmd_backend_add)
    backend_rm = _add_command(backend_sub, "rm", "remove a backend that no port rule uses")
    _add_check_flag(backend_rm)
    _add_json_compat_flag(backend_rm)
    backend_rm.add_argument("name", help="backend name")
    backend_rm.set_defaults(func=cmd_backend_rm)

    port = _add_command(subparsers, "port", "add, remove or prune port forwarding rules")
    port_sub = port.add_subparsers(dest="subcommand", required=True, help="port rule action")
    port_add = _add_command(port_sub, "add", "forward a listening port or range to a backend")
    _add_check_flag(port_add)
    _add_json_compat_flag(port_add)
    port_add.add_argument("--force", action="store_true", help="skip the local listener-conflict check")
    port_add.add_argument("proto", help="tcp or udp")
    port_add.add_argument(
        "orig_port_spec",
        help=(
            "listening port or range, such as 8080, 5001-5100 or 5001+99, optionally prefixed with "
            "a listen address, as in 203.0.113.11:8443, to apply on that address only"
        ),
    )
    port_add.add_argument("dest_addr", help="backend name or IPv4 address")
    port_add.add_argument(
        "dest_port_spec",
        nargs="?",
        help="backend port or range of the same length; defaults to the listening port",
    )
    port_add.set_defaults(func=cmd_port_add)
    port_rm = _add_command(port_sub, "rm", "remove the rule for a protocol and listening port or range")
    _add_check_flag(port_rm)
    _add_json_compat_flag(port_rm)
    port_rm.add_argument("proto", help="tcp or udp")
    port_rm.add_argument("orig_port_spec", help="listening port or range, spelled as in port add")
    port_rm.set_defaults(func=cmd_port_rm)
    port_prune = _add_command(
        port_sub,
        "prune",
        "remove every rule that matches all given filters; at least one filter is required, "
        "and matching nothing exits with status 3",
    )
    _add_check_flag(port_prune)
    _add_json_compat_flag(port_prune)
    port_prune.add_argument("--dest", metavar="NAME_OR_IP", help="only rules forwarding to this backend name or address")
    port_prune.add_argument("--proto", metavar="PROTO", help="only rules of this protocol, tcp or udp")
    port_prune.add_argument("--range", metavar="PORT_SPEC", help="only rules whose listening ports lie in this port or range")
    port_prune.set_defaults(func=cmd_port_prune)


def _add_runtime_commands(subparsers: argparse._SubParsersAction[_CliArgumentParser]) -> None:
    reload_command = _add_command(
        subparsers,
        "reload",
        "apply the saved configuration and rules, replacing LOHA's nftables table in one transaction",
    )
    _add_json_compat_flag(reload_command)
    reload_command.add_argument(
        "--drop-connections",
        action="store_true",
        help=(
            "also drop the existing connections the old rules forwarded and the new rules would "
            "not: those of mappings this reload removes or changes, and those to a listen address "
            "taken out of LISTEN_IPS (with LISTEN_IPS=dynamic a mapping covers every address); "
            "without it they keep running. Other connections are left alone. If dropping fails "
            "after the new rules are applied, the rules stay in effect and the command exits with "
            "status 8."
        ),
    )
    reload_command.set_defaults(func=cmd_reload)
    start_command = _add_command(subparsers, "start", "start the LOHA service, restoring the saved rules after a stop")
    _add_json_compat_flag(start_command)
    start_command.set_defaults(func=cmd_start)
    stop_command = _add_command(
        subparsers,
        "stop",
        "stop the LOHA service, which removes LOHA's live nftables table; the saved files are kept",
    )
    _add_json_compat_flag(stop_command)
    stop_command.set_defaults(func=cmd_stop)

    rules = _add_command(subparsers, "rules", "inspect the nftables rules LOHA generates")
    rules_sub = rules.add_subparsers(dest="subcommand", required=True, help="rules action")
    rules_render = _add_command(
        rules_sub,
        "render",
        "print the full nftables ruleset rendered from loha.conf and rules.conf, without applying it",
    )
    _add_json_compat_flag(rules_render)
    rules_render.set_defaults(func=cmd_rules_render)

    doctor = _add_command(
        subparsers,
        "doctor",
        "check systemd, the live nftables table, listener conflicts, runtime binding and system features",
    )
    _add_json_compat_flag(doctor)
    doctor.set_defaults(func=cmd_doctor)


def _add_update_commands(subparsers: argparse._SubParsersAction[_CliArgumentParser]) -> None:
    update = _add_command(subparsers, "update", "check for a newer LOHA release; it never installs anything")
    update_sub = update.add_subparsers(dest="subcommand", required=True, help="update action")
    update_status = _add_command(update_sub, "status", "show the cached update state without contacting the network")
    _add_json_compat_flag(update_status)
    update_status.set_defaults(func=cmd_update_status)
    update_check = _add_command(
        update_sub,
        "check",
        "check for a newer release now and refresh the cache; a failed check exits with status 5",
    )
    _add_json_compat_flag(update_check)
    update_check.add_argument("--auto", action="store_true", help=argparse.SUPPRESS)
    update_check.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)
    update_check.set_defaults(func=cmd_update_check)
    update_auto = _add_command(update_sub, "auto", "show or change whether the menu checks for updates automatically")
    _add_json_compat_flag(update_auto)
    update_auto.add_argument(
        "subcommand",
        nargs="?",
        default="status",
        choices=["status", "enable", "disable"],
        help="status (default) shows the setting; enable or disable changes ENABLE_UPDATE_CHECK",
    )
    update_auto.set_defaults(func=cmd_update_auto)


def _add_config_commands(subparsers: argparse._SubParsersAction[_CliArgumentParser]) -> None:
    config = _add_command(subparsers, "config", "show, change or roll back loha.conf")
    config_sub = config.add_subparsers(dest="subcommand", required=True, help="config action")
    config_keys = ", ".join(CONFIG_KEYS)
    config_show = _add_command(
        config_sub,
        "show",
        "show the core configuration with runtime binding and system-integration state",
    )
    _add_json_compat_flag(config_show)
    config_show.set_defaults(func=cmd_config_show)
    config_get = _add_command(config_sub, "get", "print one configuration value")
    _add_json_compat_flag(config_get)
    config_get.add_argument("key", help=f"configuration key, case-insensitive: {config_keys}")
    config_get.set_defaults(func=cmd_config_get)
    config_set = _add_command(
        config_sub,
        "set",
        "validate and save one configuration value; the output says whether a reload is needed",
    )
    _add_check_flag(config_set)
    _add_json_compat_flag(config_set)
    config_set.add_argument("key", help=f"configuration key, case-insensitive: {config_keys}")
    config_set.add_argument("value", help="new value; list keys take comma-separated values")
    config_set.set_defaults(func=cmd_config_set)
    config_normalize = _add_command(
        config_sub,
        "normalize",
        "rewrite loha.conf in canonical form, expanding input shortcuts",
    )
    _add_check_flag(config_normalize)
    _add_json_compat_flag(config_normalize)
    config_normalize.set_defaults(func=cmd_config_normalize)
    config_history = _add_command(config_sub, "history", "list configuration snapshots or switch them on or off")
    _add_json_compat_flag(config_history)
    config_history.add_argument(
        "subcommand",
        nargs="?",
        default="show",
        choices=["show", "enable", "disable", "status"],
        help="show (default) lists snapshots; status summarizes them; enable or disable changes ENABLE_CONFIG_HISTORY",
    )
    config_history.set_defaults(func=cmd_config_history)
    config_rollback = _add_command(config_sub, "rollback", "restore loha.conf and rules.conf from a snapshot")
    _add_json_compat_flag(config_rollback)
    config_rollback.add_argument(
        "selector",
        nargs="?",
        default="latest",
        help=f"latest (default) for the most recent rollback target, or a snapshot index from 1 to {REGULAR_SNAPSHOT_LIMIT}",
    )
    config_rollback.add_argument(
        "--apply",
        action="store_true",
        help="also apply the restored files to the running system; without it only the files are restored",
    )
    config_rollback.set_defaults(func=cmd_config_rollback)
    config_wizard = _add_command(config_sub, "wizard", "change the core configuration interactively")
    _add_json_compat_flag(config_wizard)
    config_wizard.set_defaults(func=cmd_config_wizard)


def _add_setup_command(subparsers: argparse._SubParsersAction[_CliArgumentParser]) -> None:
    setup = _add_command(
        subparsers,
        "setup",
        "configure LOHA on this host and start it; run it again to change the configuration and apply it",
    )
    setup.add_argument(
        "-y",
        "--non-interactive",
        action="store_true",
        help="do not prompt: use the --config, saved or detected configuration. Required without a terminal.",
    )
    setup.add_argument(
        "--config",
        type=Path,
        metavar="PATH",
        help=(
            "start from this loha.conf instead of /etc/loha/loha.conf or detected values; it must be "
            "a regular file owned by root and not writable by group or others, not a symbolic link, "
            "in a directory only root can change"
        ),
    )
    setup.add_argument("--dry-run", action="store_true", help="print the complete plan without changing the host")
    setup.set_defaults(func=cmd_setup)


def _add_system_feature_commands(subparsers: argparse._SubParsersAction[_CliArgumentParser]) -> None:
    rpfilter = _add_command(subparsers, "rpfilter", "show or set how LOHA manages rp_filter")
    rpfilter_sub = rpfilter.add_subparsers(dest="subcommand", required=True, help="rpfilter action")
    rpfilter_status = _add_command(rpfilter_sub, "status", "show the configured rp_filter mode and the values in effect")
    _add_json_compat_flag(rpfilter_status)
    rpfilter_status.set_defaults(func=cmd_rpfilter_status)
    rpfilter_set = _add_command(rpfilter_sub, "set", "set the rp_filter mode and apply it")
    _add_json_compat_flag(rpfilter_set)
    _add_check_flag(rpfilter_set)
    rpfilter_set.add_argument(
        "mode",
        choices=("system", "loose-scoped"),
        help="system leaves rp_filter to the host; loose-scoped sets it to 2 on the interfaces LOHA manages",
    )
    rpfilter_set.set_defaults(func=cmd_rpfilter)

    conntrack = _add_command(subparsers, "conntrack", "show or set the nf_conntrack_max target LOHA manages")
    conntrack_sub = conntrack.add_subparsers(dest="subcommand", required=True, help="conntrack action")
    conntrack_status = _add_command(conntrack_sub, "status", "show the configured conntrack setting and the values in effect")
    _add_json_compat_flag(conntrack_status)
    conntrack_status.set_defaults(func=cmd_conntrack_status)
    profile = _add_command(conntrack_sub, "profile", "apply a built-in nf_conntrack_max profile")
    _add_check_flag(profile)
    _add_json_compat_flag(profile)
    profile.add_argument("profile", choices=tuple(CONNTRACK_PROFILE_SPECS), help="built-in profile to apply")
    profile.set_defaults(func=cmd_conntrack_profile)
    custom = _add_command(conntrack_sub, "set", "apply an explicit nf_conntrack_max target")
    _add_check_flag(custom)
    _add_json_compat_flag(custom)
    custom.add_argument("max_value", type=_decimal_integer, help="target from 1 to 1,048,576")
    custom.set_defaults(func=cmd_conntrack_set)
    conntrack_system = _add_command(
        conntrack_sub,
        "system",
        "remove LOHA's conntrack tuning files and leave the setting to the host; current values are not restored",
    )
    _add_check_flag(conntrack_system)
    _add_json_compat_flag(conntrack_system)
    conntrack_system.set_defaults(func=cmd_conntrack_system)


def build_parser() -> argparse.ArgumentParser:
    parser = _CliArgumentParser(
        prog="loha",
        description=(
            "Manage LOHA port forwarding. Without a command, open the interactive menu. "
            "Every command except help and version requires root."
        ),
        epilog="Exit status: " + "; ".join(f"{code} {meaning}" for code, meaning in _EXIT_STATUS_HELP) + ".",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print one JSON document (schema version 2) instead of text, also for errors",
    )
    subparsers = parser.add_subparsers(dest="command", help="command to run")

    version = _add_command(subparsers, "version", "print the LOHA version; does not require root")
    _add_json_compat_flag(version)
    version.set_defaults(func=cmd_version)
    _add_rules_commands(subparsers)
    _add_runtime_commands(subparsers)
    _add_update_commands(subparsers)
    _add_config_commands(subparsers)
    _add_system_feature_commands(subparsers)
    _add_setup_command(subparsers)
    return parser


def main(argv: Optional[Sequence[str]] = None, *, environment: Optional[RuntimeEnvironment] = None) -> int:
    """Run the CLI; ``environment`` replaces the host's layout, adapter and root check."""
    parser = build_parser()
    argv_values = list(sys.argv[1:] if argv is None else argv)
    parse_stderr = io.StringIO()
    try:
        with redirect_stderr(parse_stderr):
            args = parser.parse_args(argv_values)
    except _JsonHelpRequested as exc:
        if "--json" in argv_values:
            _emit_json(
                _json_result_payload(
                    "help",
                    ok=True,
                    help=exc.parser.format_help(),
                )
            )
        else:
            exc.parser.print_help()
        return 0
    except SystemExit as exc:
        exit_code = int(exc.code or 0)
        if exit_code == 0:
            return 0
        captured = parse_stderr.getvalue()
        if "--json" in argv_values:
            last_line = captured.strip().splitlines()[-1] if captured.strip() else "Invalid command arguments."
            marker = ": error: "
            message = last_line.split(marker, 1)[1] if marker in last_line else last_line
            _emit_json(
                _json_error_payload(
                    message,
                    error_type="ArgumentParseError",
                    exit_code=EXIT_CODE_USAGE_OR_SYNTAX,
                )
            )
        else:
            sys.stderr.write(captured)
        return exit_code
    if args.command is None and getattr(args, "json", False):
        _emit_json(
            _json_error_payload(
                "a command is required in JSON mode",
                error_type="ArgumentParseError",
                exit_code=EXIT_CODE_USAGE_OR_SYNTAX,
            )
        )
        return EXIT_CODE_USAGE_OR_SYNTAX
    if args.command == "setup" and getattr(args, "json", False):
        # setup asks its questions on the terminal; there is no JSON form of it.
        _emit_json(
            _json_error_payload(
                "setup does not support --json",
                error_type="ArgumentParseError",
                exit_code=EXIT_CODE_USAGE_OR_SYNTAX,
            )
        )
        return EXIT_CODE_USAGE_OR_SYNTAX
    if args.command == "version":
        return cast(int, args.func(args))
    try:
        environment = _entry_environment(environment)
    except PrivilegeError as exc:
        exit_code = _exit_code_for_exception(exc)
        if getattr(args, "json", False):
            _emit_json(_json_error_payload(str(exc), error_type=exc.__class__.__name__, exit_code=exit_code))
        else:
            try:
                runtime = _public_runtime_i18n()
            except Exception:
                runtime = None
            print(_format_plain_error(runtime, exc), file=sys.stderr)
        return exit_code
    # Set for the error reports below as well as for the command itself.
    with system_adapter_for_commands(environment.adapter):
        return _run_command(args, environment.paths)


def _entry_environment(environment: Optional[RuntimeEnvironment]) -> RuntimeEnvironment:
    """The one place the CLI checks root, resolves the layout and gets the host adapter."""
    if environment is not None:
        environment.require_root()
        return environment
    require_root()
    # Built through the CLI's own factory, so replacing SubprocessSystemAdapter
    # there still reaches every command.
    return RuntimeEnvironment(paths=Paths.for_host(), adapter=command_system_adapter(), is_root=True)


def _run_command(args: argparse.Namespace, paths: Paths) -> int:
    # The layout is resolved once, in main; commands and the menu receive it
    # as an argument instead of reading it from args again.
    runtime = None
    try:
        runtime = build_runtime_i18n_for_paths(paths)
        if args.command is None:
            return _interactive_menu(paths)
        return cast(int, args.func(args, paths))
    except KeyboardInterrupt:
        if getattr(args, "json", False):
            _emit_json(
                _json_error_payload(
                    "Cancelled.",
                    error_type="KeyboardInterrupt",
                    exit_code=EXIT_CODE_CANCELLED,
                    control_plane=_json_control_plane_payload_if_available(paths),
                )
            )
        else:
            print(_t(runtime, "common.cancelled", "Cancelled.") if runtime else "Cancelled.")
        return EXIT_CODE_CANCELLED
    except Exception as exc:
        exit_code = _exit_code_for_exception(exc)
        if getattr(args, "json", False):
            _emit_json(
                _json_error_payload(
                    str(exc),
                    error_type=exc.__class__.__name__,
                    exit_code=exit_code,
                    control_plane=_json_control_plane_payload_if_available(paths),
                    code=exc.code if isinstance(exc, ConnectionsError) else None,
                    details=exc.details
                    if isinstance(exc, (ConnectionsError, DroppedButUnverifiedError, ConfigValueError))
                    else None,
                )
            )
        else:
            if runtime is None:
                try:
                    runtime = _public_runtime_i18n()
                except Exception:
                    runtime = None
            print(_format_plain_error(runtime, exc) if runtime else f"ERROR: {exc}")
        return exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
