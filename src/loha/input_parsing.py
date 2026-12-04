from typing import Optional, Tuple


class InputValidationError(ValueError):
    """Raised when interactive user input cannot be parsed safely."""


def is_ascii_digits(text: str) -> bool:
    """Whether ``text`` is a non-empty run of the digits 0-9.

    str.isdigit() alone also accepts superscripts such as U+00B2, which int()
    then rejects with a ValueError, and other scripts' digits such as the
    Arabic-Indic ones, which int() quietly reads as a number.
    """
    return text.isascii() and text.isdigit()


def read_answer(prompt: str) -> str:
    """Read one answer like input(); the end of input (Ctrl-D) counts as Ctrl-C.

    Every question already handles Ctrl-C, by cancelling the wizard or the
    command, so the end of input ends each question the same way.
    """
    try:
        return input(prompt)
    except EOFError:
        raise KeyboardInterrupt from None


def parse_yes_no(raw: str, *, default: Optional[bool] = None) -> bool:
    normalized = raw.strip().lower()
    if not normalized:
        if default is None:
            raise InputValidationError("a yes/no answer is required")
        return default
    if normalized in {"y", "yes"}:
        return True
    if normalized in {"n", "no"}:
        return False
    raise InputValidationError("invalid yes/no answer")


def parse_menu_indices(raw: str, *, size: int, allow_multiple: bool) -> Tuple[int, ...]:
    tokens = [token.strip() for token in raw.split(",")]
    if any(not token for token in tokens):
        raise InputValidationError("selection contains an empty item")
    parsed = []
    seen = set()
    for token in tokens:
        if not is_ascii_digits(token):
            raise InputValidationError("selection must use numeric menu tokens")
        index = int(token, 10) - 1
        if index < 0 or index >= size:
            raise InputValidationError("selection is out of range")
        if index in seen:
            raise InputValidationError("selection contains duplicate items")
        seen.add(index)
        parsed.append(index)
    if not allow_multiple and len(parsed) != 1:
        raise InputValidationError("exactly one menu item is required")
    return tuple(parsed)
