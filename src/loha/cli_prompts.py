"""Terminal input for the interactive menus: validated prompts, yes/no and
submenu choices, and running a menu action with errors shown as localized
text.
"""

from __future__ import annotations

from typing import Callable, Iterable, Optional, TypeVar

from .config import (
    join_csv,
    normalize_counter_mode,
    normalize_integer_value,
    normalize_toggle,
    parse_csv,
)
from .exceptions import ConfigValidationError, RulesValidationError
from .i18n import RuntimeI18N, runtime_translate as _t
from .input_parsing import InputValidationError, parse_yes_no, read_answer
from .rules import (
    normalize_destination,
    parse_listen_spec,
    parse_port_spec,
    validate_backend_name,
)
from .cli_protocol import _format_plain_error


_T = TypeVar("_T")


def _print_menu_error(runtime: RuntimeI18N, exc: Exception) -> None:
    print(_format_plain_error(runtime, exc))


def _run_menu_action(runtime: RuntimeI18N, func: Callable[..., _T], *args: object, **kwargs: object) -> Optional[_T]:
    try:
        return func(*args, **kwargs)
    except KeyboardInterrupt:
        print(_t(runtime, "common.cancelled", "Cancelled."))
        return None
    except Exception as exc:
        _print_menu_error(runtime, exc)
        return None


def _prompt_validated_text(
    runtime: RuntimeI18N,
    key: str,
    default_text: str,
    *,
    default_value: str = "",
    validator: Optional[Callable[[str], str]] = None,
    input_func: Optional[Callable[[str], str]] = None,
    allow_empty: bool = False,
) -> str:
    input_func = input_func or read_answer
    while True:
        prompt = _t(runtime, key, default_text)
        if default_value:
            prompt = f"{prompt} [{default_value}]"
        raw = input_func(prompt + ": ").strip() or default_value
        if not raw:
            if allow_empty:
                return ""
            print(_t(runtime, "wizard.error.required_value", "A value is required."))
            continue
        if validator is None:
            return raw
        try:
            return validator(raw)
        except (ConfigValidationError, RulesValidationError) as exc:
            print(_format_plain_error(runtime, exc))


def _prompt_positive_int(
    runtime: RuntimeI18N,
    key: str,
    default_text: str,
    *,
    validation_key: str = "VALUE",
    default_value: str = "",
    minimum: int = 1,
    maximum: Optional[int] = None,
) -> int:
    normalized = _prompt_validated_text(
        runtime,
        key,
        default_text,
        default_value=default_value,
        validator=lambda raw: normalize_integer_value(
            raw,
            validation_key,
            minimum=minimum,
            maximum=maximum,
        ),
    )
    return int(normalized, 10)


def _prompt_yes_no(
    runtime: RuntimeI18N,
    key: str,
    default_text: str,
    *,
    default: bool,
    input_func: Optional[Callable[[str], str]] = None,
    **values: object,
) -> bool:
    input_func = input_func or read_answer
    while True:
        raw = input_func(_t(runtime, key, default_text, **values) + ": ").strip()
        try:
            return parse_yes_no(raw, default=default)
        except InputValidationError:
            print(_t(runtime, "common.invalid_choice", "Invalid choice."))


def _prompt_submenu_choice(runtime: RuntimeI18N) -> str:
    return read_answer(
        _t(
            runtime,
            "menu.prompt.enter_back",
            "Enter a number to choose, or press Enter to go back",
        )
        + ": "
    ).strip()


def _normalize_iface_csv_text(value: str) -> str:
    return join_csv(parse_csv(value, kind="iface"))


def _normalize_cidr_csv_text(value: str) -> str:
    return join_csv(parse_csv(value, kind="cidr"))


def _toggle_status_text(runtime: RuntimeI18N, value: str) -> str:
    normalized = normalize_toggle(value, allow_auto=False)
    return _t(runtime, f"common.state.{normalized}", normalized.title())


def _counter_mode_text(runtime: RuntimeI18N, value: str) -> str:
    normalized = normalize_counter_mode(value)
    return _t(
        runtime,
        f"wizard.steps.counter_mode.options.{normalized}",
        {
            "off": "Off",
            "minimal": "Minimal (important rules only)",
            "all": "All rules",
        }[normalized],
    )


def _validate_backend_name_text(value: str) -> str:
    return validate_backend_name(value.strip())


def _validate_port_spec_text(value: str) -> str:
    return parse_port_spec(value, allow_plus=True).canonical


def _validate_listen_spec_text(value: str) -> str:
    listen_ip, listen = parse_listen_spec(value, allow_plus=True)
    return listen.canonical if listen_ip is None else f"{listen_ip}:{listen.canonical}"


def _validate_destination_text(value: str) -> str:
    return normalize_destination(value.strip())


def _print_status_option_menu(
    runtime: RuntimeI18N,
    *,
    title_key: str,
    title_default: str,
    description_key: str,
    description_default: str,
    status_lines: Iterable[str],
    options: dict[str, tuple[str, str, str]],
) -> None:
    print(_t(runtime, title_key, title_default))
    print(_t(runtime, description_key, description_default))
    for line in status_lines:
        print(f"  {line}")
    for token, (_value, key, default_text) in options.items():
        print(f" {token}. {_t(runtime, key, default_text)}")
    print(f" 0. {_t(runtime, 'common.back', 'Back')}")


def _prompt_history_apply(runtime: RuntimeI18N) -> bool:
    return _prompt_yes_no(
        runtime,
        "history.rollback.apply_prompt",
        "Apply restored configuration immediately with `loha reload`? [y/N]",
        default=False,
    )
