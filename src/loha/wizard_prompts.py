"""Terminal input for the configuration wizard: single and multiple choice
menus, free text with validation, and the localized texts of each step.

Every prompt treats the cancel words as a request to leave the wizard.
"""

from typing import Callable, List, Optional, Sequence, Tuple

from .exceptions import ConfigValidationError
from .i18n import RuntimeI18N, runtime_translate as _t
from .input_parsing import InputValidationError, is_ascii_digits, parse_menu_indices
from .models import MenuOption
from .steps import STEPS


WIZARD_CANCEL_TOKENS = {"0", "cancel", "quit", "q"}


def _read_wizard_input(
    prompt: str,
    *,
    input_func: Callable[[str], str],
    allow_cancel: bool = True,
) -> str:
    raw = input_func(prompt)
    normalized = raw.strip()
    if allow_cancel and normalized.lower() in WIZARD_CANCEL_TOKENS:
        raise KeyboardInterrupt("wizard cancelled")
    return normalized


def ordered_unique_values(*groups: Sequence[str]) -> Tuple[str, ...]:
    ordered: List[str] = []
    seen = set()
    for group in groups:
        for value in group:
            if not value or value in seen:
                continue
            seen.add(value)
            ordered.append(value)
    return tuple(ordered)


def _looks_like_menu_selection(raw: str) -> bool:
    return all(is_ascii_digits(char) or char == "," or char.isspace() for char in raw)


def step_title(step_id: str, i18n: Optional[RuntimeI18N]) -> str:
    step = STEPS[step_id]
    return _t(i18n, f"wizard.steps.{step_id}.title", step.title)


def step_description(step_id: str, i18n: Optional[RuntimeI18N]) -> str:
    step = STEPS[step_id]
    return _t(i18n, f"wizard.steps.{step_id}.description", step.description)


def step_options(step_id: str, i18n: Optional[RuntimeI18N]) -> Tuple[MenuOption, ...]:
    step = STEPS[step_id]
    localized: List[MenuOption] = []
    for option in step.options:
        option_key = option.value.replace("-", "_")
        label = _t(
            i18n,
            f"wizard.steps.{step_id}.options.{option_key}",
            option.label,
        )
        localized.append(MenuOption(option.token, label, option.value, option.recommended))
    return tuple(localized)


def prompt_menu_single(
    title: str,
    description: str,
    options: Sequence[MenuOption],
    *,
    default_value: Optional[str],
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
    allow_cancel: bool = True,
    prompt_key: str = "wizard.prompt.menu_default",
    prompt_default: str = "Enter a number to choose, or press Enter for {default_token}",
) -> str:
    print(title)
    print(description)
    recommended = next((option for option in options if option.recommended), options[0])
    for option in options:
        suffix = ""
        if option.recommended:
            suffix = f" {_t(i18n, 'wizard.option.recommended', '(recommended)')}"
        print(f" {option.token}. {option.label}{suffix}")
    default_token = next((option.token for option in options if option.value == default_value), recommended.token)
    while True:
        raw = _read_wizard_input(
            _t(
                i18n,
                prompt_key,
                prompt_default,
                default_token=default_token,
            )
            + ": ",
            input_func=input_func,
            allow_cancel=allow_cancel,
        )
        if not raw:
            raw = default_token
        chosen = next((option for option in options if option.token == raw), None)
        if chosen:
            return chosen.value
        print(_t(i18n, "common.invalid_choice", "Invalid choice."))


def prompt_menu_multi(
    title: str,
    description: str,
    candidates: Sequence[str],
    *,
    default_values: Sequence[str],
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> str:
    print(title)
    print(description)
    for index, candidate in enumerate(candidates, start=1):
        suffix = ""
        if candidate in default_values:
            suffix = f" {_t(i18n, 'wizard.option.current', '(current)')}"
        print(f" {index}. {candidate}{suffix}")
    default_display = ",".join(default_values)
    while True:
        prompt = _t(
            i18n,
            "wizard.prompt.multi_default",
            "Enter comma-separated numbers ({default_display})",
            default_display=default_display or "-",
        )
        if not default_values:
            prompt = _t(i18n, "wizard.prompt.multi", "Enter comma-separated numbers")
        raw = _read_wizard_input(prompt + ": ", input_func=input_func, allow_cancel=True)
        if not raw and default_values:
            return ",".join(default_values)
        try:
            selected = [candidates[index] for index in parse_menu_indices(raw, size=len(candidates), allow_multiple=True)]
        except InputValidationError:
            print(_t(i18n, "wizard.error.invalid_multi_selection", "Invalid selection."))
            continue
        if not selected:
            print(_t(i18n, "wizard.error.required_selection", "At least one value is required."))
            continue
        return ",".join(selected)


def prompt_text(
    title: str,
    description: str,
    *,
    default_value: Optional[str],
    placeholder: str,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
    validator: Optional[Callable[[str], str]] = None,
) -> str:
    print(title)
    print(description)
    return _prompt_text_value(
        default_value=default_value,
        placeholder=placeholder,
        input_func=input_func,
        i18n=i18n,
        validator=validator,
    )


def _prompt_text_value(
    *,
    default_value: Optional[str],
    placeholder: str,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
    validator: Optional[Callable[[str], str]] = None,
) -> str:
    while True:
        prompt = placeholder
        if default_value:
            prompt = _t(
                i18n,
                "wizard.prompt.text_default",
                "{placeholder} [{default_value}]",
                placeholder=placeholder,
                default_value=default_value,
            )
        raw = _read_wizard_input(prompt + ": ", input_func=input_func, allow_cancel=True)
        if raw:
            if validator is None:
                return raw
            try:
                return validator(raw)
            except ConfigValidationError as exc:
                print(_t(i18n, "common.error", "ERROR: {message}", message=str(exc)))
                continue
        if default_value:
            if validator is None:
                return default_value
            try:
                return validator(default_value)
            except ConfigValidationError as exc:
                print(_t(i18n, "common.error", "ERROR: {message}", message=str(exc)))
                continue
        print(_t(i18n, "wizard.error.required_value", "A value is required."))


def prompt_candidates_or_text_multi(
    title: str,
    description: str,
    candidates: Sequence[str],
    *,
    default_values: Sequence[str],
    placeholder: str,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
    text_validator: Optional[Callable[[str], str]] = None,
) -> str:
    print(title)
    print(description)
    menu_values = ordered_unique_values(default_values, candidates)
    for index, candidate in enumerate(menu_values, start=1):
        suffix = ""
        if candidate in default_values:
            suffix = f" {_t(i18n, 'wizard.option.current', '(current)')}"
        print(f" {index}. {candidate}{suffix}")
    default_display = ",".join(default_values)
    while True:
        prompt = _t(
            i18n,
            "wizard.prompt.multi_or_manual_default",
            "Enter comma-separated menu numbers, or enter values directly ({default_display})",
            default_display=default_display or "-",
        )
        if not default_values:
            prompt = _t(
                i18n,
                "wizard.prompt.multi_or_manual",
                "Enter comma-separated menu numbers, or enter values directly",
            )
        raw = _read_wizard_input(prompt + ": ", input_func=input_func, allow_cancel=True)
        if not raw:
            if default_values:
                return ",".join(default_values)
            print(_t(i18n, "wizard.error.required_selection", "At least one value is required."))
            continue
        if _looks_like_menu_selection(raw):
            try:
                selected = [menu_values[index] for index in parse_menu_indices(raw, size=len(menu_values), allow_multiple=True)]
            except InputValidationError:
                print(_t(i18n, "wizard.error.invalid_multi_selection", "Invalid selection."))
                continue
            if not selected:
                print(_t(i18n, "wizard.error.required_selection", "At least one value is required."))
                continue
            return ",".join(selected)
        if text_validator is not None:
            try:
                return text_validator(raw)
            except ConfigValidationError as exc:
                print(_t(i18n, "common.error", "ERROR: {message}", message=str(exc)))
                continue
        print(_t(i18n, "wizard.error.invalid_multi_selection", "Invalid selection."))
        continue
