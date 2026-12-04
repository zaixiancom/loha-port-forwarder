"""The interactive main menu: backends, port rules, language, and editing
rules.conf.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Callable, Optional, Tuple

from .control_tx import (
    build_desired_snapshot_from_texts,
    commit_desired_state,
    parse_desired_texts,
    read_desired_texts,
    saved_texts,
)
from .locks import control_lock
from .exceptions import ApplyError, ConfigMissingError, LohaError
from .i18n import (
    RuntimeI18N,
    build_runtime_i18n_for_paths,
    render_localized_message,
    select_locale_interactive,
    runtime_translate as _t,
)
from .input_parsing import InputValidationError, parse_yes_no, read_answer
from .loader import LoaderService
from .models import Paths
from .rules import load_rules, parse_listen_spec, validate_backend_ip
from .runtime_binding import listener_conflicts
from .secure_fs import ensure_private_directory, utf8_text
from .system import SystemAdapter
from .update import (
    load_update_settings,
    read_update_state,
    should_trigger_auto_check,
    spawn_background_auto_check,
)
from .version import __version__
from .cli_state import _load_or_default_config, _ruleset_differs, _save_followup, command_system_adapter
from .cli_prompts import (
    _print_menu_error,
    _prompt_submenu_choice,
    _prompt_validated_text,
    _prompt_yes_no,
    _run_menu_action,
    _validate_backend_name_text,
    _validate_destination_text,
    _validate_listen_spec_text,
    _validate_port_spec_text,
)
from .cli_service import _apply_desired_runtime, _render_as_loaded
from .cli_views import _print_save_followup, _update_banner_text
from .cli_commands import (
    cmd_backend_add,
    cmd_backend_rm,
    cmd_list,
    cmd_port_add,
    cmd_port_rm,
)
from .cli_config_commands import cmd_config_set
from .cli_settings_menu import _menu_advanced


def _change_language_menu_label(runtime: RuntimeI18N) -> str:
    english = "Change Language"
    localized = _t(runtime, "menu.main.change_language", english)
    if runtime.locale.split("_", 1)[0] == "en" or localized == english:
        return english
    return f"{localized} / {english}"


def _menu_change_language(paths: Paths, runtime: RuntimeI18N) -> None:
    locale = select_locale_interactive(
        runtime,
        recommended_locale=runtime.locale,
        title_key="menu.language.title",
        title_default="LOHA Language",
        description_key="menu.language.description",
        description_default="Choose the LOHA interface language.",
        prompt_key="menu.language.prompt",
        prompt_default="Enter number or locale code (press Enter for {recommended})",
    )
    if locale == runtime.locale:
        return
    _run_menu_action(
        runtime,
        cmd_config_set,
        argparse.Namespace(key="LOCALE", value=locale),
        paths,
    )


def _resolve_editor_command(runtime: Optional[RuntimeI18N], editor_raw: str = "") -> str:
    candidate = (editor_raw or os.environ.get("EDITOR", "") or "nano").strip()
    if not candidate:
        candidate = "nano"
    # The editor runs without a shell, so "vim -f" would name a program
    # called "vim -f"; refuse it instead of reporting it as missing.
    if any(char.isspace() for char in candidate):
        raise ApplyError(
            _t(
                runtime,
                "menu.edit.editor_invalid",
                "EDITOR must be one executable path or name, without spaces or other whitespace.",
            )
        )
    # shutil.which() also returns FIFOs and devices that carry an execute bit.
    resolved = candidate if "/" in candidate else shutil.which(candidate)
    if resolved is None or not os.path.lexists(resolved):
        raise ApplyError(_t(runtime, "menu.edit.editor_missing", "Editor not found: {editor}", editor=candidate))
    if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
        raise ApplyError(
            _t(runtime, "menu.edit.editor_not_file", "EDITOR is not an executable regular file: {editor}", editor=resolved)
        )
    return resolved


def _validate_rules_after_edit(
    paths: Paths,
    runtime: Optional[RuntimeI18N] = None,
    adapter: Optional[SystemAdapter] = None,
    *,
    rules_text: Optional[str] = None,
) -> str:
    adapter = adapter or command_system_adapter()
    service = LoaderService(paths=paths, adapter=adapter)
    if rules_text is None:
        return service.check(runtime=runtime)
    # The saved pair may not fit together (a save cut between its two
    # renames); what has to fit is the saved loha.conf and the edited rules.
    with control_lock(paths) as lock:
        config_text, _saved_rules_text = read_desired_texts(lock)
    staged_snapshot = build_desired_snapshot_from_texts(config_text, rules_text)
    return service.check(runtime=runtime, snapshot=staged_snapshot)


def _edit_rules_conf(
    paths: Paths,
    runtime: RuntimeI18N,
    *,
    adapter: Optional[SystemAdapter] = None,
    run_editor: Callable[..., object] = subprocess.run,
    ) -> int:
    adapter = adapter or command_system_adapter()
    editor = _resolve_editor_command(runtime)
    with control_lock(paths) as lock:
        config_exists = paths.loha_conf.exists()
        expected_texts = saved_texts(lock)
    if not config_exists:
        # Without loha.conf there is nothing to check the edited rules against.
        raise ConfigMissingError()
    current_config_text, current_rules_text = expected_texts
    # Refuse to edit next to files that do not parse. A pair that parses
    # but does not fit together is let through: editing rules.conf is one
    # way to repair it, and the edited pair is checked before it is saved.
    parse_desired_texts(current_config_text, current_rules_text)
    # The editor works on a copy in the runtime directory: a tmpfs, so a copy
    # left by a killed editor goes with the next reboot and never sits next to
    # the saved configuration.
    ensure_private_directory(paths.run_dir, owner=paths.owner_uid)
    stage_dir = Path(tempfile.mkdtemp(prefix="rules-edit-", dir=paths.run_dir))
    staged_rules = stage_dir / "rules.conf"
    keep_copy = False
    try:
        staged_rules.write_text(current_rules_text, encoding="utf-8")
        checked = _edit_until_checked(paths, runtime, adapter, editor, staged_rules, run_editor)
        if checked is None:
            print(_t(runtime, "menu.edit.discarded", "Edits discarded; rules.conf is unchanged."))
            return 1
        edited_rules_text, validation_message = checked
        if validation_message:
            print(validation_message)
        edited = edited_rules_text != current_rules_text
        if edited:
            try:
                with control_lock(paths) as lock:
                    # Refused unless the saved pair is still the one the edit started from.
                    commit_desired_state(
                        lock,
                        config_text=current_config_text,
                        rules_text=edited_rules_text,
                        source="cli",
                        reason="raw-rules-edit",
                        expected_texts=expected_texts,
                    )
            except Exception:
                # Edits that passed the check are not thrown away because
                # another command saved first or the lock was busy.
                keep_copy = True
                raise
        print(_t(runtime, "menu.edit.pass", "rules.conf validation passed."))
        reaches_table = edited and _ruleset_differs(expected_texts, (current_config_text, edited_rules_text))
        _print_save_followup(runtime, _save_followup(paths, adapter, reaches_table=reaches_table))
        return 0
    except KeyboardInterrupt:
        # Ctrl-C, or the end of input at a question, keeps unsaved edits.
        try:
            keep_copy = staged_rules.read_bytes() != current_rules_text.encode("utf-8")
        except FileNotFoundError:
            keep_copy = False
        raise
    finally:
        if keep_copy:
            print(
                _t(
                    runtime,
                    "menu.edit.copy_kept",
                    "rules.conf is unchanged; your edits are kept in {path} until the next reboot.",
                    path=staged_rules,
                )
            )
        else:
            shutil.rmtree(stage_dir, ignore_errors=True)


def _edit_until_checked(
    paths: Paths,
    runtime: RuntimeI18N,
    adapter: SystemAdapter,
    editor: str,
    staged_rules: Path,
    run_editor: Callable[..., object],
) -> Optional[Tuple[str, str]]:
    """Run the editor on the copy until it passes the check or is discarded.

    Returns the edited text and the check's message, or None when the
    user discards the edits after a failed check. Each new round
    opens the same copy, so nothing typed before is lost.
    """
    while True:
        launched = run_editor([editor, str(staged_rules)], check=False)
        if getattr(launched, "returncode", 0) != 0:
            raise ApplyError(
                _t(
                    runtime,
                    "menu.edit.launch_fail",
                    "Editor exited with status {code}: {editor}",
                    code=str(getattr(launched, "returncode", 1)),
                    editor=editor,
                )
            )
        print(_t(runtime, "menu.edit.validating", "Validating edited rules.conf..."))
        try:
            edited_rules_text = utf8_text(staged_rules, staged_rules.read_bytes())
            return edited_rules_text, _validate_rules_after_edit(paths, runtime, adapter, rules_text=edited_rules_text)
        # What a bad edit or a busy host raises; a defect still fails loudly.
        except (LohaError, OSError, UnicodeDecodeError) as exc:
            print(_t(runtime, "menu.edit.fail", "rules.conf validation failed."))
            _print_menu_error(runtime, exc)
        if not _prompt_yes_no(
            runtime,
            "menu.edit.retry_prompt",
            "Edit the same copy again? Answer n to discard your edits [Y/n]",
            default=True,
        ):
            return None


def _confirm_rules_conf_edit(
    runtime: RuntimeI18N,
    *,
    input_func: Optional[Callable[[str], str]] = None,
    output_func: Callable[[str], None] = print,
) -> bool:
    input_func = input_func or read_answer
    output_func(
        _t(
            runtime,
            "menu.edit.warning_intro",
            "This opens the raw rules.conf editor and is intended for advanced users.",
        )
    )
    output_func(
        _t(
            runtime,
            "menu.edit.warning_recommendation",
            "For routine changes, prefer the backend and port menus.",
        )
    )
    output_func(
        _t(
            runtime,
            "menu.edit.warning_validation",
            "LOHA will validate rules.conf after the editor exits.",
        )
    )
    output_func(
        _t(
            runtime,
            "menu.edit.warning_comments",
            "Comments in rules.conf are not kept: the next LOHA command that changes the rules or the configuration rewrites the file without them.",
        )
    )
    while True:
        raw = input_func(
            _t(
                runtime,
                "menu.edit.continue_prompt",
                "Continue editing rules.conf? [y/N]",
            )
            + ": "
        ).strip()
        try:
            return parse_yes_no(raw, default=False)
        except InputValidationError:
            output_func(_t(runtime, "common.invalid_choice", "Invalid choice."))


def _menu_backend(paths: Paths, runtime: RuntimeI18N) -> None:
    while True:
        print(_t(runtime, "menu.backend.title", "Manage Backends"))
        print(f" 1. {_t(runtime, 'menu.backend.add', 'Add backend')}")
        print(f" 2. {_t(runtime, 'menu.backend.remove', 'Remove backend')}")
        print(f" 0. {_t(runtime, 'common.back', 'Back')}")
        sub = _prompt_submenu_choice(runtime)
        if sub in {"", "0"}:
            return
        if sub == "1":
            name = _prompt_validated_text(
                runtime,
                "menu.backend.name_prompt",
                "Backend name",
                validator=_validate_backend_name_text,
            )
            ip = _prompt_validated_text(
                runtime,
                "menu.backend.ip_prompt",
                "IPv4 address",
                validator=validate_backend_ip,
            )
            # The command changes the address of an existing name without asking.
            try:
                previous = load_rules(paths.rules_conf).backend_map().get(name)
            except (LohaError, OSError, UnicodeDecodeError):
                # The command reads the rules again and reports why it cannot.
                previous = None
            if previous is not None and previous != ip and not _prompt_yes_no(
                runtime,
                "menu.backend.replace_confirm",
                "Backend {name} points to {old}. Change it to {new}? [y/N]",
                default=False,
                name=name,
                old=previous,
                new=ip,
            ):
                continue
            _run_menu_action(
                runtime,
                cmd_backend_add,
                argparse.Namespace(name=name, ip=ip),
                paths,
            )
            continue
        if sub == "2":
            name = _prompt_validated_text(
                runtime,
                "menu.backend.name_prompt",
                "Backend name",
                validator=_validate_backend_name_text,
            )
            _run_menu_action(
                runtime,
                cmd_backend_rm,
                argparse.Namespace(name=name),
                paths,
            )
            continue
        print(_t(runtime, "common.invalid_choice", "Invalid choice."))


def _menu_add_port(paths: Paths, runtime: RuntimeI18N) -> None:
    adapter = command_system_adapter()
    while True:
        print(_t(runtime, "menu.port_add.title", "Add Port Forwarding Rule"))
        print(f" 1. {_t(runtime, 'menu.port_add.protocol.tcp', 'TCP')}")
        print(f" 2. {_t(runtime, 'menu.port_add.protocol.udp', 'UDP')}")
        print(f" 0. {_t(runtime, 'common.back', 'Back')}")
        sub = _prompt_submenu_choice(runtime)
        if sub in {"", "0"}:
            return
        proto = {"1": "tcp", "2": "udp"}.get(sub)
        if proto is None:
            print(_t(runtime, "common.invalid_choice", "Invalid choice."))
            continue
        orig = _prompt_validated_text(
            runtime,
            "menu.port_add.orig_prompt",
            "Original port spec (address:port for one listen address)",
            validator=_validate_listen_spec_text,
        )
        dest = _prompt_validated_text(
            runtime,
            "menu.port_add.dest_prompt",
            "Destination backend name or IPv4",
            validator=_validate_destination_text,
        )
        dest_port = _prompt_validated_text(
            runtime,
            "menu.port_add.dest_port_prompt",
            "Destination port spec [default=orig]",
            default_value=orig.rpartition(":")[2],
            validator=_validate_port_spec_text,
        )
        force = False
        listen_ip, listen = parse_listen_spec(orig, allow_plus=True)
        try:
            config = _load_or_default_config(paths, adapter=adapter)
        except (LohaError, OSError, UnicodeDecodeError):
            # The command reads the configuration again and reports why it cannot.
            config = None
        conflicts = () if config is None else listener_conflicts(config, adapter, [(proto, listen_ip, listen)])
        if conflicts is None:
            if _prompt_yes_no(
                runtime,
                "menu.port_add.listener_scan_unavailable",
                "Local listener scan is unavailable. Continue anyway? [y/N]",
                default=False,
            ):
                force = True
            else:
                continue
        elif conflicts:
            if _prompt_yes_no(
                runtime,
                "menu.port_add.listener_conflict_confirm",
                "Local listener conflict detected on {proto} {ports}. Continue anyway? [y/N]",
                default=False,
                proto=proto,
                ports=",".join(str(port) for _proto, port in conflicts),
            ):
                force = True
            else:
                continue
        _run_menu_action(
            runtime,
            cmd_port_add,
            argparse.Namespace(
                proto=proto,
                orig_port_spec=orig,
                dest_addr=dest,
                dest_port_spec=dest_port,
                force=force,
            ),
            paths,
        )


def _menu_del_port(paths: Paths, runtime: RuntimeI18N) -> None:
    while True:
        print(_t(runtime, "menu.port_del.title", "Delete Port Forwarding Rule"))
        print(f" 1. {_t(runtime, 'menu.port_add.protocol.tcp', 'TCP')}")
        print(f" 2. {_t(runtime, 'menu.port_add.protocol.udp', 'UDP')}")
        print(f" 0. {_t(runtime, 'common.back', 'Back')}")
        sub = _prompt_submenu_choice(runtime)
        if sub in {"", "0"}:
            return
        proto = {"1": "tcp", "2": "udp"}.get(sub)
        if proto is None:
            print(_t(runtime, "common.invalid_choice", "Invalid choice."))
            continue
        orig = _prompt_validated_text(
            runtime,
            "menu.port_del.orig_prompt",
            "Original port spec (address:port for one listen address)",
            validator=_validate_listen_spec_text,
        )
        _run_menu_action(
            runtime,
            cmd_port_rm,
            argparse.Namespace(proto=proto, orig_port_spec=orig),
            paths,
        )


def _interactive_menu(paths: Paths) -> int:
    adapter = command_system_adapter()
    auto_check_attempted = False
    while True:
        runtime = build_runtime_i18n_for_paths(paths)
        update_state = read_update_state(paths)
        update_settings = load_update_settings(paths)
        print(f"LOHA Port Forwarder v{__version__}")
        if update_state.update_available:
            print(_update_banner_text(runtime, update_state))
        print(f" 1. {_t(runtime, 'menu.main.status', 'List current status and rules')}")
        print(f" 2. {_t(runtime, 'menu.main.backend', 'Manage backends')}")
        print(f" 3. {_t(runtime, 'menu.main.add_port', 'Add port forwarding rule')}")
        print(f" 4. {_t(runtime, 'menu.main.del_port', 'Delete port forwarding rule')}")
        print(f" 5. {_t(runtime, 'menu.main.reload', 'Apply rules (reload)')}")
        print(f" 6. {_t(runtime, 'menu.main.edit', 'Edit rules.conf')}")
        print(f" 7. {_t(runtime, 'menu.main.rendered_rules', 'Preview rendered nft rules (current config)')}")
        print(f" 8. {_t(runtime, 'menu.main.advanced', 'Advanced settings')}")
        print(f" 9. {_change_language_menu_label(runtime)}")
        print(f" 0. {_t(runtime, 'common.exit', 'Exit')}")
        if not auto_check_attempted and should_trigger_auto_check(paths, settings=update_settings, state=update_state):
            spawn_background_auto_check()
            auto_check_attempted = True
        choice = read_answer(_t(runtime, "menu.choice", "Choice") + ": ").strip()
        if choice == "0":
            return 0
        if choice == "1":
            _run_menu_action(
                runtime,
                cmd_list,
                argparse.Namespace(),
                paths,
            )
        elif choice == "2":
            _menu_backend(paths, runtime)
        elif choice == "3":
            _menu_add_port(paths, runtime)
        elif choice == "4":
            _menu_del_port(paths, runtime)
        elif choice == "5":
            result = _run_menu_action(
                runtime,
                lambda: _apply_desired_runtime(paths, adapter=adapter, runtime=runtime),
            )
            if result:
                print(result)
        elif choice == "6":
            if _confirm_rules_conf_edit(runtime):
                _run_menu_action(runtime, _edit_rules_conf, paths, runtime, adapter=adapter)
        elif choice == "7":
            shown = _run_menu_action(runtime, _render_as_loaded, paths, adapter)
            if shown is not None:
                rendered, notes = shown
                print(rendered.full_ruleset)
                for note in notes:
                    print(render_localized_message(note, runtime))
        elif choice == "8":
            _menu_advanced(paths, runtime)
        elif choice == "9":
            _menu_change_language(paths, runtime)
        else:
            print(_t(runtime, "common.invalid_choice", "Invalid choice."))
        print()
