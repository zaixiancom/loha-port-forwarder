from __future__ import annotations

import http.client
import json
import re
import socket
import subprocess
import sys
import threading
import time
from dataclasses import fields
from http.client import HTTPException
from pathlib import Path
from typing import Any, Mapping, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.request import (
    HTTPDefaultErrorHandler,
    HTTPErrorProcessor,
    HTTPSHandler,
    OpenerDirector,
    ProxyHandler,
    Request,
    UnknownHandler,
)

from .config import normalize_toggle
from .exceptions import ApplyError, ConfigValidationError, ControlLockError
from .i18n import read_first_config_value
from .locks import update_check_lock
from .models import Paths, UpdateSettings, UpdateState
from .secure_fs import write_private_text_atomic
from .version import __version__


GITHUB_REPOSITORY = "zaixiancom/loha-port-forwarder"
UPDATE_CHECK_INTERVAL_SECONDS = 24 * 60 * 60
UPDATE_HTTP_TIMEOUT_SECONDS = 5.0
UPDATE_USER_AGENT = f"loha-port-forwarder/{__version__}"
# The check runs as root, so a hostile or broken endpoint must not make it
# buffer an unbounded body. GitHub's repository and latest-release replies
# for this project are a few kilobytes.
UPDATE_RESPONSE_MAX_BYTES = 64 * 1024
# UPDATE_HTTP_TIMEOUT_SECONDS bounds each socket operation, so a server that
# sends one byte at a time could otherwise keep the check, and the update lock,
# busy for hours. Each request must finish within this limit, counted from the
# start of the TCP connection. Name resolution happens before it and is bounded
# only by the system resolver.
UPDATE_RESPONSE_DEADLINE_SECONDS = 15.0
# C0 and C1 controls, DEL, and the bidirectional controls that can reorder or
# hide text on a terminal. Text from the network goes into the state file, the
# JSON output, the terminal and error messages, so it is cleaned where it is
# read, before anything validates or quotes it.
_UNSAFE_TEXT = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# The background check needs no setting from the caller; a proxy, CA bundle or
# locale left in the environment would change a run nobody sees.
BACKGROUND_CHECK_ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
# ASCII digits only: str.isdigit() also accepts superscripts, which int()
# rejects, and other scripts' digits. Nine digits per part keeps int() far
# from its conversion limit.
_VERSION = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9})*")


def _request(url: str, *, accept: str = "application/json") -> Request:
    return Request(
        url,
        headers={
            "Accept": accept,
            "User-Agent": UPDATE_USER_AGENT,
        },
    )


class _TimedHTTPSHandler(HTTPSHandler):
    """Opens one https request and shuts its socket down at the time limit.

    A socket timeout bounds each read, not the exchange: a server can drip the
    status line, the headers, repeated 100 Continue replies, chunked trailers,
    a proxy's CONNECT reply or the TLS handshake one byte at a time. A timer
    started with the TCP connection shuts the socket down at the limit, which
    ends whichever of those reads is blocked; overdue() then tells the caller
    that the exchange failed, even when the cut looked like a normal end of
    the body. A thread rather than a signal, because the caller need not be
    the main thread.
    """

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self._started: Optional[float] = None
        self._expired = False
        self._timer: Optional[threading.Timer] = None
        self._watched: Optional[socket.socket] = None

    def https_open(self, req: Request) -> http.client.HTTPResponse:
        return self.do_open(self._connection, req)

    def _connection(self, host: str, **kwargs: Any) -> http.client.HTTPSConnection:
        connection = http.client.HTTPSConnection(host, **kwargs)
        # HTTPConnection.connect() opens its socket, to a proxy as well,
        # through this attribute.
        connection._create_connection = self._connect  # type: ignore[attr-defined]
        return connection

    def _connect(
        self, address: Tuple[str, int], timeout: float, source_address: Optional[Tuple[str, int]] = None
    ) -> socket.socket:
        host, port = address
        candidates = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        self._started = time.monotonic()
        self._timer = threading.Timer(UPDATE_RESPONSE_DEADLINE_SECONDS, self._expire)
        self._timer.daemon = True
        self._timer.start()
        error: OSError = TimeoutError("no address to connect to")
        for family, kind, proto, _name, target in candidates:
            remaining = self._started + UPDATE_RESPONSE_DEADLINE_SECONDS - time.monotonic()
            if remaining <= 0:
                break
            sock = socket.socket(family, kind, proto)
            try:
                if source_address:
                    sock.bind(source_address)
                sock.settimeout(min(timeout, remaining))
                sock.connect(target)
                sock.settimeout(timeout)
                with self._lock:
                    if self._expired:
                        raise TimeoutError("connection opened after the time limit")
                    # A shutdown through a duplicate reaches the socket even
                    # after the TLS layer has taken over the original object.
                    self._watched = sock.dup()
                return sock
            except OSError as exc:
                sock.close()
                error = exc
        raise error

    def _expire(self) -> None:
        with self._lock:
            self._expired = True
            if self._watched is not None:
                try:
                    self._watched.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # Already closed by the peer; nothing left to stop.

    def overdue(self) -> bool:
        if self._started is None:
            return False
        with self._lock:
            expired = self._expired
        return expired or time.monotonic() - self._started > UPDATE_RESPONSE_DEADLINE_SECONDS

    def close(self) -> None:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            if self._watched is not None:
                self._watched.close()
                self._watched = None


def _open_json_url(url: str, what: str) -> Mapping[str, object]:
    """Fetch one JSON object; every failure except an HTTP status is an ApplyError."""

    request = _request(url, accept="application/vnd.github+json")
    https = _TimedHTTPSHandler()
    # build_opener() would add HTTPRedirectHandler, which reads a redirect's
    # whole body before following it to any scheme or address. Without it a 3xx
    # reaches HTTPDefaultErrorHandler unread and fails the check. Only https is
    # opened; ProxyHandler keeps an operator's proxy working for manual checks.
    opener = OpenerDirector()
    for handler in (ProxyHandler(), https, HTTPDefaultErrorHandler(), HTTPErrorProcessor(), UnknownHandler()):
        opener.add_handler(handler)
    try:
        with opener.open(request, timeout=UPDATE_HTTP_TIMEOUT_SECONDS) as response:
            charset = response.headers.get_content_charset() or "utf-8"
            body = response.read(UPDATE_RESPONSE_MAX_BYTES + 1)
    except (OSError, HTTPException) as exc:
        # Refused or reset connections, timeouts, TLS errors, a truncated
        # reply, or an HTTP status, which the caller interprets.
        if isinstance(exc, HTTPError):
            exc.close()
        if not https.overdue():
            if isinstance(exc, HTTPError):
                raise
            detail = exc.reason if isinstance(exc, URLError) else exc
            raise ApplyError(f"{what} failed: {_network_text(detail) or type(exc).__name__}") from exc
    finally:
        https.close()
    if https.overdue():
        raise ApplyError(f"{what} took longer than {UPDATE_RESPONSE_DEADLINE_SECONDS:g} seconds.")
    if len(body) > UPDATE_RESPONSE_MAX_BYTES:
        raise ApplyError(f"Update metadata response is larger than {UPDATE_RESPONSE_MAX_BYTES} bytes.")
    try:
        payload = json.loads(body.decode(charset))
    except (ValueError, LookupError) as exc:
        raise ApplyError(f"{what} failed: the response is not JSON in a known charset: {_network_text(exc)}") from exc
    if not isinstance(payload, dict):
        raise ApplyError(f"{what} failed: the response is not a JSON object.")
    return payload


def _network_text(value: object) -> str:
    return _UNSAFE_TEXT.sub("", str(value)).strip()


def _text_field(payload: Mapping[str, object], key: str) -> str:
    """A cleaned string field; JSON null or any other type counts as missing, not as its repr."""
    value = payload.get(key)
    return _network_text(value) if isinstance(value, str) else ""


def _write_json_atomic(path: Path, payload: Mapping[str, object], *, owner: int) -> None:
    write_private_text_atomic(path, json.dumps(payload, indent=2, sort_keys=True) + "\n", owner=owner)


def _parse_version_tuple(text: str) -> Tuple[int, ...]:
    candidate = (text or "").strip()
    if candidate.startswith(("v", "V")):
        candidate = candidate[1:]
    if not _VERSION.fullmatch(candidate):
        return ()
    return tuple(int(part, 10) for part in candidate.split("."))


def _compare_versions(left: str, right: str) -> int:
    left_tuple = _parse_version_tuple(left)
    right_tuple = _parse_version_tuple(right)
    if not left_tuple or not right_tuple:
        raise ApplyError(f"Unable to compare versions: {left!r} vs {right!r}")
    max_len = max(len(left_tuple), len(right_tuple))
    padded_left = left_tuple + (0,) * (max_len - len(left_tuple))
    padded_right = right_tuple + (0,) * (max_len - len(right_tuple))
    if padded_left < padded_right:
        return -1
    if padded_left > padded_right:
        return 1
    return 0


def _normalize_settings_toggle(value: str) -> bool:
    try:
        return normalize_toggle(value, allow_auto=False) == "on"
    except ConfigValidationError:
        # An unreadable value must not opt the host into network checks.
        return False


def load_update_settings(paths: Paths) -> UpdateSettings:
    config_path = paths.loha_conf
    try:
        auto_value = read_first_config_value("ENABLE_UPDATE_CHECK", (config_path,))
        fallback_url = read_first_config_value("UPDATE_FALLBACK_URL", (config_path,)).strip()
    except (OSError, UnicodeDecodeError):
        # The command that needs loha.conf reports why it cannot be read; here
        # an unreadable file, like an unreadable value, opts into nothing.
        return UpdateSettings(auto_enabled=False, fallback_url="")
    auto_enabled = _normalize_settings_toggle(auto_value)
    # This reads loha.conf without validating it, so re-apply the https-only
    # rule here: urlopen would also open file:// and ftp:// URLs.
    if not fallback_url.startswith("https://"):
        fallback_url = ""
    return UpdateSettings(auto_enabled=auto_enabled, fallback_url=fallback_url)


def read_update_state(paths: Paths) -> UpdateState:
    """The cached result of the last check; a missing or damaged file reads as no check yet."""
    never_checked = UpdateState(current_version=__version__)
    try:
        payload = json.loads(paths.update_state_file.read_text(encoding="utf-8"))
    # ValueError covers bytes that are not UTF-8 and text that is not JSON.
    except (OSError, ValueError):
        return never_checked
    if not isinstance(payload, dict):
        return never_checked
    values: dict[str, Any] = {}
    for field in fields(UpdateState):
        default = getattr(never_checked, field.name)
        value = payload.get(field.name, default)
        # Exact types: a "false" string or a true epoch is not what LOHA
        # writes, and str() or bool() would turn it into a different value.
        if type(value) is not type(default):
            return never_checked
        values[field.name] = value
    return UpdateState(**values)


def write_update_state(paths: Paths, state: UpdateState) -> UpdateState:
    _write_json_atomic(
        paths.update_state_file,
        {
            "current_version": state.current_version or __version__,
            "checked_at_epoch": int(state.checked_at_epoch or time.time()),
            "source": state.source,
            "repo_status": state.repo_status,
            "latest_version": state.latest_version,
            "latest_tag": state.latest_tag,
            "published_at": state.published_at,
            "release_notes_url": state.release_notes_url,
            "update_available": bool(state.update_available),
            "error_code": state.error_code,
            "error_message": state.error_message,
        },
        owner=paths.owner_uid,
    )
    return read_update_state(paths)


def update_check_is_stale(state: UpdateState, *, now: Optional[int] = None) -> bool:
    current_time = int(time.time()) if now is None else int(now)
    if state.checked_at_epoch <= 0:
        return True
    return current_time - state.checked_at_epoch >= UPDATE_CHECK_INTERVAL_SECONDS


def should_trigger_auto_check(
    paths: Paths,
    *,
    settings: Optional[UpdateSettings] = None,
    state: Optional[UpdateState] = None,
    now: Optional[int] = None,
) -> bool:
    settings = settings or load_update_settings(paths)
    if not settings.auto_enabled:
        return False
    state = state or read_update_state(paths)
    return update_check_is_stale(state, now=now)


def _github_repo_api_url() -> str:
    return f"https://api.github.com/repos/{GITHUB_REPOSITORY}"


def _github_latest_release_api_url() -> str:
    return f"https://api.github.com/repos/{GITHUB_REPOSITORY}/releases/latest"


def _build_success_state(
    *,
    checked_at_epoch: int,
    source: str,
    repo_status: str,
    latest_version: str,
    latest_tag: str,
    published_at: str,
    release_notes_url: str,
) -> UpdateState:
    return UpdateState(
        current_version=__version__,
        checked_at_epoch=checked_at_epoch,
        source=source,
        repo_status=repo_status,
        latest_version=latest_version,
        latest_tag=latest_tag,
        published_at=published_at,
        release_notes_url=release_notes_url,
        update_available=_compare_versions(__version__, latest_version) < 0,
        error_code="",
        error_message="",
    )


def _build_error_state(
    *,
    checked_at_epoch: int,
    repo_status: str,
    error_code: str,
    error_message: str,
    source: str = "",
) -> UpdateState:
    return UpdateState(
        current_version=__version__,
        checked_at_epoch=checked_at_epoch,
        source=source,
        repo_status=repo_status,
        error_code=error_code,
        error_message=error_message,
    )


def _github_repo_status() -> str:
    try:
        payload = _open_json_url(_github_repo_api_url(), "GitHub repository check")
    except HTTPError as exc:
        if exc.code == 404:
            return "missing"
        if exc.code in {403, 429}:
            raise ApplyError("GitHub update check was rate-limited.")
        raise ApplyError(f"GitHub repository check failed with HTTP {exc.code}.") from exc
    if bool(payload.get("archived", False)):
        return "archived"
    return "active"


def _latest_release_from_github(*, checked_at_epoch: int) -> UpdateState:
    try:
        payload = _open_json_url(_github_latest_release_api_url(), "GitHub latest release check")
    except HTTPError as exc:
        if exc.code in {403, 429}:
            raise ApplyError("GitHub release check was rate-limited.")
        if exc.code == 404:
            raise ApplyError("GitHub latest release metadata is unavailable.")
        raise ApplyError(f"GitHub latest release check failed with HTTP {exc.code}.") from exc

    tag = _text_field(payload, "tag_name")
    latest_version = tag[1:] if tag.startswith(("v", "V")) else tag
    if not _parse_version_tuple(latest_version):
        raise ApplyError(f"GitHub latest release tag is not a supported version: {tag or '(empty)'}")
    return _build_success_state(
        checked_at_epoch=checked_at_epoch,
        source="github",
        repo_status="active",
        latest_version=latest_version,
        latest_tag=tag,
        published_at=_text_field(payload, "published_at"),
        release_notes_url=_text_field(payload, "html_url"),
    )


def _latest_release_from_fallback(
    *,
    fallback_url: str,
    repo_status: str,
    checked_at_epoch: int,
) -> UpdateState:
    if not fallback_url:
        raise ApplyError("No fallback update metadata URL is configured.")
    try:
        payload = _open_json_url(fallback_url, "Fallback update metadata check")
    except HTTPError as exc:
        raise ApplyError(f"Fallback update metadata check failed with HTTP {exc.code}.") from exc

    latest_version = _text_field(payload, "version")
    if not _parse_version_tuple(latest_version):
        raise ApplyError("Fallback update metadata is missing a valid `version` field.")
    published_at = _text_field(payload, "published_at")
    if not published_at:
        raise ApplyError("Fallback update metadata is missing `published_at`.")
    return _build_success_state(
        checked_at_epoch=checked_at_epoch,
        source="fallback",
        repo_status=repo_status,
        latest_version=latest_version,
        latest_tag=_text_field(payload, "tag"),
        published_at=published_at,
        release_notes_url=_text_field(payload, "release_notes_url"),
    )


def check_for_updates(
    paths: Paths,
    *,
    automatic: bool = False,
    raise_on_error: bool = False,
) -> UpdateState:
    checked_at_epoch = int(time.time())
    settings = load_update_settings(paths)
    # A manual check waits a moment for another one; the automatic one never waits.
    with update_check_lock(paths, timeout_seconds=0.0 if automatic else 1.0) as acquired:
        if not acquired:
            if automatic:
                return read_update_state(paths)
            raise ControlLockError("Another update check is already running.")

        repo_status = "unknown"
        try:
            repo_status = _github_repo_status()
            if repo_status == "active":
                state = _latest_release_from_github(checked_at_epoch=checked_at_epoch)
            elif settings.fallback_url:
                state = _latest_release_from_fallback(
                    fallback_url=settings.fallback_url,
                    repo_status=repo_status,
                    checked_at_epoch=checked_at_epoch,
                )
            else:
                error_code = "repo_archived_no_fallback" if repo_status == "archived" else "repo_missing_no_fallback"
                message = (
                    "GitHub repository is archived and no fallback update metadata URL is configured."
                    if repo_status == "archived"
                    else "GitHub repository is unavailable and no fallback update metadata URL is configured."
                )
                state = _build_error_state(
                    checked_at_epoch=checked_at_epoch,
                    repo_status=repo_status,
                    error_code=error_code,
                    error_message=message,
                )
        except Exception as exc:
            # Everything in this block handles what a remote server sent, so a
            # failure it raises is a failed check, recorded below and raised
            # again when the caller asked for errors, never an unhandled exit
            # that leaves no state behind.
            state = _build_error_state(
                checked_at_epoch=checked_at_epoch,
                repo_status=repo_status,
                error_code="check_failed",
                error_message=_network_text(exc) or type(exc).__name__,
            )
        written_state = write_update_state(paths, state)
        if raise_on_error and written_state.error_code:
            raise ApplyError(written_state.error_message)
        return written_state


def spawn_background_auto_check() -> bool:
    package_root = Path(__file__).resolve().parent.parent
    args = [
        sys.executable,
        "-I",
        "-S",
        str(Path(__file__).resolve().with_name("startup.py")),
        "loha.cli",
        "update",
        "check",
        "--auto",
        "--quiet",
    ]
    try:
        subprocess.Popen(
            args,
            cwd=str(package_root),
            env=dict(BACKGROUND_CHECK_ENVIRONMENT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except OSError:
        return False
    return True
