"""How CLI results reach callers: exit codes, the JSON envelope and its
schema version, and the mapping from exceptions to exit codes, error codes
and localized error text.
"""

from __future__ import annotations

import json
from dataclasses import is_dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

from .exceptions import (
    ApplyError,
    ConfigMissingError,
    ConnectionsError,
    ControlLockError,
    ControlStateError,
    ConfigSyntaxError,
    ConfigValidationError,
    HistoryError,
    PrivilegeError,
    RulesSyntaxError,
    RulesValidationError,
    StalePlanError,
)
from .i18n import RuntimeI18N, error_text, runtime_translate as _t
from .input_parsing import InputValidationError
from .models import LocalizedMessage


EXIT_CODE_GENERIC_ERROR = 1
EXIT_CODE_USAGE_OR_SYNTAX = 2
EXIT_CODE_VALIDATION = 3
EXIT_CODE_LOCK = 4
EXIT_CODE_APPLY = 5
EXIT_CODE_HISTORY = 6
EXIT_CODE_PERMISSION = 7
EXIT_CODE_CONNECTIONS = 8
EXIT_CODE_NOT_CONFIGURED = 9
EXIT_CODE_CANCELLED = 130
# Shown in `loha --help`; a test checks that every exit code above is listed.
_EXIT_STATUS_HELP = (
    (0, "success"),
    (EXIT_CODE_GENERIC_ERROR, "any other error, such as an unsafe path or a failed setup step"),
    (EXIT_CODE_USAGE_OR_SYNTAX, "invalid arguments or a syntax error in loha.conf or rules.conf"),
    (EXIT_CODE_VALIDATION, "validation failed"),
    (EXIT_CODE_LOCK, "another LOHA operation is in progress, or it changed the saved files while this one ran"),
    (EXIT_CODE_APPLY, "applying the change failed"),
    (EXIT_CODE_HISTORY, "configuration history or rollback failed"),
    (EXIT_CODE_PERMISSION, "root privileges are required"),
    (EXIT_CODE_CONNECTIONS, "dropping connections failed"),
    (EXIT_CODE_NOT_CONFIGURED, "loha.conf is missing: run loha setup first"),
    (EXIT_CODE_CANCELLED, "cancelled"),
)


def _jsonable(value: object) -> Any:
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value):
        return {
            name: _jsonable(getattr(value, name))
            for name in value.__dataclass_fields__
        }
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(item) for item in value]
    return value


# Every machine response; v1 is gone, not kept alongside.
JSON_SCHEMA_VERSION = 2


def _emit_json(payload: Mapping[str, object]) -> None:
    body = dict(payload)
    body["schema_version"] = JSON_SCHEMA_VERSION
    print(json.dumps(_jsonable(body), indent=2, sort_keys=True))


def _error_category_for_exit_code(exit_code: int) -> str:
    if exit_code == EXIT_CODE_USAGE_OR_SYNTAX:
        return "syntax"
    if exit_code == EXIT_CODE_VALIDATION:
        return "validation"
    if exit_code == EXIT_CODE_LOCK:
        return "lock"
    if exit_code == EXIT_CODE_APPLY:
        return "apply"
    if exit_code == EXIT_CODE_HISTORY:
        return "history"
    if exit_code == EXIT_CODE_PERMISSION:
        return "permission"
    if exit_code == EXIT_CODE_CONNECTIONS:
        return "connections"
    if exit_code == EXIT_CODE_NOT_CONFIGURED:
        return "not_configured"
    if exit_code == EXIT_CODE_CANCELLED:
        return "cancelled"
    return "internal"


def _error_code_for_exit_code(exit_code: int) -> str:
    if exit_code == EXIT_CODE_USAGE_OR_SYNTAX:
        return "invalid_request"
    if exit_code == EXIT_CODE_VALIDATION:
        return "validation_failed"
    if exit_code == EXIT_CODE_LOCK:
        return "lock_conflict"
    if exit_code == EXIT_CODE_APPLY:
        return "apply_failed"
    if exit_code == EXIT_CODE_HISTORY:
        return "history_failed"
    if exit_code == EXIT_CODE_PERMISSION:
        return "permission_denied"
    if exit_code == EXIT_CODE_NOT_CONFIGURED:
        return "config_missing"
    if exit_code == EXIT_CODE_CANCELLED:
        return "cancelled"
    return "unexpected_failure"


def _result_code_for_category(category: str) -> str:
    if category in {"start", "stop"}:
        return category
    if category == "update_auto":
        return "update"
    if category.endswith("_update"):
        return "update"
    if category.endswith("_check"):
        return "check"
    if category.endswith("_render"):
        return "render"
    if category.endswith("_status"):
        return "status"
    if category == "reload":
        return "reload"
    if category == "rollback":
        return "rollback"
    if category == "state_summary":
        return "summary"
    if category == "config_show":
        return "show"
    if category == "config_get":
        return "get"
    if category == "history_show":
        return "show"
    if category == "doctor_report":
        return "report"
    return "result"


def _json_result_payload(category: str, **payload: object) -> dict[str, Any]:
    body: dict[str, Any] = {
        "result": {
            "code": _result_code_for_category(category),
            "category": category,
        }
    }
    body.update(payload)
    return body


def _json_error_payload(
    message: str,
    *,
    error_type: str,
    exit_code: int,
    details: object = None,
    control_plane: object = None,
    code: Optional[str] = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": False,
        "error": {
            "code": code or _error_code_for_exit_code(exit_code),
            "category": _error_category_for_exit_code(exit_code),
            "type": error_type,
            "message": message,
            "exit_code": exit_code,
            "details": _jsonable(details if details is not None else {}),
        },
    }
    if control_plane is not None:
        payload["control_plane"] = control_plane
    return payload


def _exit_code_for_exception(exc: Exception) -> int:
    if isinstance(exc, PrivilegeError):
        return EXIT_CODE_PERMISSION
    if isinstance(exc, (ConfigSyntaxError, RulesSyntaxError)):
        return EXIT_CODE_USAGE_OR_SYNTAX
    if isinstance(exc, (ConfigValidationError, RulesValidationError, InputValidationError)):
        return EXIT_CODE_VALIDATION
    # A stale plan saved nothing and is retried like a lock conflict.
    if isinstance(exc, (ControlLockError, StalePlanError)):
        return EXIT_CODE_LOCK
    if isinstance(exc, (ApplyError, ControlStateError)):
        return EXIT_CODE_APPLY
    if isinstance(exc, HistoryError):
        return EXIT_CODE_HISTORY
    if isinstance(exc, ConnectionsError):
        return EXIT_CODE_CONNECTIONS
    if isinstance(exc, ConfigMissingError):
        return EXIT_CODE_NOT_CONFIGURED
    return EXIT_CODE_GENERIC_ERROR


def _localized_exception_message(runtime: Optional[RuntimeI18N], exc: Exception) -> str:
    if runtime is None:
        return str(exc)
    if isinstance(exc, PrivilegeError):
        return _t(
            runtime,
            "common.root_required",
            "LOHA management commands require root privileges.",
        )
    return error_text(runtime, exc)


def _format_plain_error(runtime: Optional[RuntimeI18N], exc: Exception) -> str:
    message = _localized_exception_message(runtime, exc)
    exit_code = _exit_code_for_exception(exc)
    if exit_code == EXIT_CODE_LOCK:
        return _t(
            runtime,
            "common.error_with_code",
            "ERROR [{code}]: {message}",
            code=_error_code_for_exit_code(exit_code),
            message=message,
        )
    return _t(runtime, "common.error", "ERROR: {message}", message=message)


def _json_localized_message(message: LocalizedMessage) -> dict[str, Any]:
    payload: dict[str, Any] = _jsonable(message)
    payload["rendered"] = message.render()
    return payload
