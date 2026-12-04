import http.client
import io
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from loha.cli import build_parser, main
from loha.config import normalize_mapping, render_canonical_text
from loha.models import Paths, UpdateState
from loha.locks import update_check_lock
from loha.update import (
    UPDATE_RESPONSE_MAX_BYTES,
    check_for_updates,
    load_update_settings,
    read_update_state,
    should_trigger_auto_check,
    spawn_background_auto_check,
    write_update_state,
)
from loha.version import __version__
from runtime_helpers import make_directory, other_install_markers


REPO_PATH = "/repos/zaixiancom/loha-port-forwarder"
RELEASE_PATH = REPO_PATH + "/releases/latest"
RELEASE = {"tag_name": "v9.9.9", "published_at": "2026-04-27T00:00:00Z", "html_url": "https://example.invalid/r"}
# C0, DEL, C1 and the bidirectional controls that can reorder or hide terminal text.
CONTROL_CHARACTERS = "\x00\x07\x1b\n\r\t\x7f\x85\x9b\u061c\u200e\u200f\u202a\u202e\u2066\u2069"


def json_reply(payload, *, status=200, content_type="application/json; charset=utf-8", headers=()):
    def reply(handler):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            handler.send_header(name, value)
        handler.end_headers()
        handler.wfile.write(body)

    return reply


def has_control_character(text: str) -> bool:
    return any(character in text for character in CONTROL_CHARACTERS)


class LocalMetadataServer:
    """Answers every update-check request from 127.0.0.1, whatever host the URL names.

    The check only speaks https; inside the ``with`` block the TLS connection is
    replaced with a plain one to this server, so everything above the socket is
    the real code. Routes are keyed by request path, or by "CONNECT" for a proxy
    tunnel request.
    """

    def __init__(self, routes):
        self.routes = routes
        self.requests = []
        # Set on exit, so a handler that stalls or drips can stop early.
        self.release = threading.Event()
        self._stack = ExitStack()

    def __enter__(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, key):
                server.requests.append(key)
                route = server.routes.get(key)
                if route is None:
                    self.send_error(599)
                    return
                try:
                    route(self)
                except ConnectionError:
                    pass  # The check hung up on a reply it refused, as it should.

            def do_GET(self):
                self._answer(self.path)

            def do_CONNECT(self):
                self._answer("CONNECT")

            def log_message(self, format, *args):
                pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        httpd.daemon_threads = True
        self._stack.callback(httpd.server_close)
        port = httpd.server_port
        self.url = f"http://127.0.0.1:{port}"
        threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True).start()
        self._stack.callback(httpd.shutdown)
        # Runs first on exit: wake blocked handlers before shutting down.
        self._stack.callback(self.release.set)

        class LocalConnection(http.client.HTTPConnection):
            def __init__(self, host, *, context=None, check_hostname=None, **kwargs):
                super().__init__("127.0.0.1", port, **kwargs)

        self._stack.enter_context(patch("http.client.HTTPSConnection", LocalConnection))
        # An inherited proxy setting would send the request somewhere else.
        environment = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
        self._stack.enter_context(patch.dict(os.environ, environment, clear=True))
        return self

    def __exit__(self, *exc_info):
        self._stack.close()


class UpdateTests(unittest.TestCase):
    def _paths(self):
        temp_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, temp_dir, ignore_errors=True)
        return Paths(
            owner_uid=os.getuid(),
            etc_dir=temp_dir / "etc",
            run_dir=temp_dir / "run",
            prefix=temp_dir / "prefix",
            systemd_unit_dir=temp_dir / "systemd",
            other_install_markers=other_install_markers(temp_dir),
        )

    def _write_config(self, paths: Paths, *, auto_enabled: str = "on", fallback_url: str = ""):
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "ENABLE_CONFIG_HISTORY": "on",
                "ENABLE_UPDATE_CHECK": auto_enabled,
                "UPDATE_FALLBACK_URL": fallback_url,
                "LOCALE": "en_US",
            }
        )
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text(render_canonical_text(config), encoding="utf-8")
        paths.rules_conf.write_text("", encoding="utf-8")

    def test_check_for_updates_uses_github_when_repo_is_active(self):
        paths = self._paths()
        self._write_config(paths)
        with patch(
            "loha.update._open_json_url",
            side_effect=[
                {"archived": False},
                {
                    "tag_name": "v9.9.9",
                    "published_at": "2026-04-27T00:00:00Z",
                    "html_url": "https://example.invalid/release",
                },
            ],
        ) as open_mock:
            state = check_for_updates(paths, automatic=False, raise_on_error=True)
        # The published repository; the clone URL in the public docs must name the same one.
        self.assertEqual(
            [
                "https://api.github.com/repos/zaixiancom/loha-port-forwarder",
                "https://api.github.com/repos/zaixiancom/loha-port-forwarder/releases/latest",
            ],
            [call.args[0] for call in open_mock.call_args_list],
        )
        self.assertEqual("github", state.source)
        self.assertEqual("active", state.repo_status)
        self.assertEqual("9.9.9", state.latest_version)
        self.assertTrue(state.update_available)
        self.assertTrue(paths.update_state_file.exists())

    def test_check_for_updates_uses_fallback_when_repo_is_archived(self):
        paths = self._paths()
        self._write_config(paths, fallback_url="https://fallback.invalid/update.json")
        with patch(
            "loha.update._open_json_url",
            side_effect=[
                {"archived": True},
                {
                    "version": "9.9.9",
                    "published_at": "2026-04-27T00:00:00Z",
                    "release_notes_url": "https://fallback.invalid/release-notes",
                },
            ],
        ):
            state = check_for_updates(paths, automatic=False, raise_on_error=True)
        self.assertEqual("fallback", state.source)
        self.assertEqual("archived", state.repo_status)
        self.assertEqual("9.9.9", state.latest_version)

    def test_check_for_updates_records_missing_repo_without_fallback(self):
        paths = self._paths()
        self._write_config(paths)
        with patch("loha.update._github_repo_status", return_value="missing"):
            state = check_for_updates(paths, automatic=True, raise_on_error=False)
        self.assertEqual("missing", state.repo_status)
        self.assertEqual("repo_missing_no_fallback", state.error_code)
        self.assertIn("no fallback", state.error_message)

    def test_non_https_fallback_in_an_edited_config_is_never_opened(self):
        paths = self._paths()
        self._write_config(paths, fallback_url="https://fallback.invalid/update.json")
        text = paths.loha_conf.read_text(encoding="utf-8")
        paths.loha_conf.write_text(
            text.replace("https://fallback.invalid/update.json", "file:///etc/passwd"),
            encoding="utf-8",
        )
        with (
            patch("loha.update._github_repo_status", return_value="archived"),
            patch("loha.update._open_json_url") as open_mock,
        ):
            state = check_for_updates(paths, automatic=True, raise_on_error=False)
        open_mock.assert_not_called()
        self.assertEqual("repo_archived_no_fallback", state.error_code)

    def test_should_trigger_auto_check_respects_interval_and_setting(self):
        paths = self._paths()
        self._write_config(paths, auto_enabled="off")
        write_update_state(
            paths,
            UpdateState(current_version=__version__, checked_at_epoch=1),
        )
        self.assertFalse(should_trigger_auto_check(paths, now=10**9))

        self._write_config(paths, auto_enabled="on")
        self.assertFalse(should_trigger_auto_check(paths, now=1 + 60))
        self.assertTrue(should_trigger_auto_check(paths, now=1 + 24 * 60 * 60))

    def test_unreadable_setting_counts_as_disabled(self):
        paths = self._paths()
        self._write_config(paths, auto_enabled="on")
        text = paths.loha_conf.read_text(encoding="utf-8")
        paths.loha_conf.write_text(
            text.replace('ENABLE_UPDATE_CHECK="on"', 'ENABLE_UPDATE_CHECK="sometimes"'),
            encoding="utf-8",
        )
        self.assertFalse(should_trigger_auto_check(paths, now=10**9))

    def test_a_loha_conf_that_is_not_utf8_leaves_update_checks_off(self):
        paths = self._paths()
        self._write_config(paths, auto_enabled="on", fallback_url="https://example.invalid/latest.json")
        paths.loha_conf.write_bytes(paths.loha_conf.read_bytes() + b"# \xff\n")
        settings = load_update_settings(paths)
        self.assertFalse(settings.auto_enabled)
        self.assertEqual("", settings.fallback_url)
        self.assertFalse(should_trigger_auto_check(paths, now=10**9))

    def test_a_damaged_state_file_reads_as_never_checked(self):
        paths = self._paths()
        self._write_config(paths)
        written = write_update_state(paths, UpdateState(current_version=__version__, checked_at_epoch=5, latest_version="9.9.9"))
        good = json.loads(paths.update_state_file.read_text(encoding="utf-8"))
        self.assertEqual(written, read_update_state(paths))
        cases = {
            "a list": b"[]",
            "a string": b'"x"',
            "not UTF-8": json.dumps(good).encode("utf-8").replace(b"9.9.9", b"9.9.\xff"),
            "a string epoch": json.dumps({**good, "checked_at_epoch": "5"}).encode("utf-8"),
            "a superscript epoch": json.dumps({**good, "checked_at_epoch": "\u00b2"}).encode("utf-8"),
            "a boolean epoch": json.dumps({**good, "checked_at_epoch": True}).encode("utf-8"),
            "a string flag": json.dumps({**good, "update_available": "false"}).encode("utf-8"),
            "a number version": json.dumps({**good, "latest_version": 9}).encode("utf-8"),
            "a null text": json.dumps({**good, "error_message": None}).encode("utf-8"),
        }
        for label, data in cases.items():
            with self.subTest(label):
                paths.update_state_file.write_bytes(data)
                self.assertEqual(UpdateState(current_version=__version__), read_update_state(paths))
                # A damaged state is due for a check, not a reason to fail one.
                self.assertTrue(should_trigger_auto_check(paths, now=10**9))

    def test_response_over_the_size_limit_fails_the_check_unparsed(self):
        def padded(payload: dict, excess: bytes) -> bytes:
            # Valid JSON padded to exactly the limit; any excess byte makes it
            # invalid, so parsing an oversized reply would raise, not fail cleanly.
            body = json.dumps(payload).encode("utf-8")
            body = body[:-1] + b', "pad": "' + b"x" * (UPDATE_RESPONSE_MAX_BYTES - len(body) - 11) + b'"}'
            self.assertEqual(UPDATE_RESPONSE_MAX_BYTES, len(body))
            return body + excess

        for excess, expected_error in ((b"", ""), (b"x", "check_failed")):
            with self.subTest(excess=excess):
                paths = self._paths()
                self._write_config(paths)
                routes = {
                    REPO_PATH: json_reply(padded({"archived": False}, excess)),
                    RELEASE_PATH: json_reply(padded(RELEASE, excess)),
                }
                with LocalMetadataServer(routes):
                    state = check_for_updates(paths, automatic=False, raise_on_error=False)
                self.assertEqual(expected_error, state.error_code)
                self.assertEqual(not expected_error, state.update_available)
                if expected_error:
                    self.assertIn("larger than", state.error_message)

    def test_redirect_fails_the_check_without_following_it(self):
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                paths = self._paths()
                self._write_config(paths)

                def redirect(handler):
                    json_reply(b"", status=status, headers=[("Location", server.url + "/moved")])(handler)

                server = LocalMetadataServer(
                    {REPO_PATH: redirect, "/moved": json_reply({"archived": False}), RELEASE_PATH: json_reply(RELEASE)},
                )
                with server:
                    state = check_for_updates(paths, automatic=True, raise_on_error=False)
                self.assertEqual("check_failed", state.error_code)
                self.assertIn(f"HTTP {status}", state.error_message)
                self.assertEqual([REPO_PATH], server.requests)

    def test_unusable_responses_are_recorded_as_a_failed_check(self):
        cases = {
            "not json": json_reply(b"<html>rate limited</html>", content_type="text/html"),
            "unknown charset": json_reply({"archived": False}, content_type="application/json; charset=x-no-such"),
            "undecodable bytes": json_reply(b'{"archived": "\xff"}'),
            "top-level array": json_reply([{"archived": False}]),
        }
        for name, reply in cases.items():
            with self.subTest(name):
                paths = self._paths()
                self._write_config(paths)
                with LocalMetadataServer({REPO_PATH: reply, RELEASE_PATH: json_reply(RELEASE)}):
                    state = check_for_updates(paths, automatic=True, raise_on_error=False)
                self.assertEqual("check_failed", state.error_code)
                self.assertEqual("check_failed", json.loads(paths.update_state_file.read_text())["error_code"])

    def test_stalled_response_is_recorded_as_a_failed_check(self):
        paths = self._paths()
        self._write_config(paths)

        def stall(handler):
            handler.send_response(200)
            handler.send_header("Content-Length", "100")
            handler.end_headers()
            handler.wfile.write(b"{")
            handler.wfile.flush()
            server.release.wait(10)

        server = LocalMetadataServer({REPO_PATH: stall})
        with server, patch("loha.update.UPDATE_HTTP_TIMEOUT_SECONDS", 0.2):
            state = check_for_updates(paths, automatic=True, raise_on_error=False)
        self.assertEqual("check_failed", state.error_code)

    def test_every_phase_of_a_slow_response_counts_against_the_time_limit(self):
        # Each piece arrives well inside the per-read timeout, so only a limit on
        # the whole exchange stops the server from holding the update lock.
        body = json.dumps({"archived": False}).encode("utf-8")
        headers = b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body)

        def dripper(slow, head=b""):
            def reply(handler):
                handler.wfile.write(head)
                for index in range(len(slow)):
                    if server.release.wait(0.05):
                        return
                    handler.wfile.write(slow[index:index + 1])
                    handler.wfile.flush()

            return reply

        def repeated(prefix, piece, suffix):
            def reply(handler):
                handler.wfile.write(prefix)
                for _ in range(80):
                    if server.release.wait(0.05):
                        return
                    handler.wfile.write(piece)
                    handler.wfile.flush()
                handler.wfile.write(suffix)

            return reply

        def lingering_close(handler):
            # No Content-Length: the body ends when the server closes, late.
            handler.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + body)
            handler.wfile.flush()
            server.release.wait(1.5)

        chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        chunked += b"%x\r\n%s\r\n0\r\n" % (len(body), body)
        cases = {
            "status line and headers": {REPO_PATH: dripper(b"HTTP/1.0 200 OK\r\n" + b"X-Pad: " + b"x" * 60 + b"\r\n" + headers + body)},
            "repeated 100 Continue": {REPO_PATH: repeated(b"", b"HTTP/1.1 100 Continue\r\n\r\n", b"HTTP/1.0 200 OK\r\n" + headers + body)},
            "chunked trailer": {REPO_PATH: repeated(chunked, b"X-Trailer: x\r\n", b"\r\n")},
            "body": {REPO_PATH: dripper(body + b" " * 60, head=b"HTTP/1.0 200 OK\r\n" + headers)},
            "close after the body": {REPO_PATH: lingering_close},
            "proxy CONNECT reply": {"CONNECT": dripper(b"HTTP/1.0 200 Connection established\r\n" + b"X-Pad: " + b"x" * 60 + b"\r\n\r\n")},
        }
        for name, routes in cases.items():
            with self.subTest(name):
                paths = self._paths()
                self._write_config(paths)
                server = LocalMetadataServer({**routes, RELEASE_PATH: json_reply(RELEASE)})
                with server, patch("loha.update.UPDATE_RESPONSE_DEADLINE_SECONDS", 0.5):
                    if "CONNECT" in routes:
                        os.environ["https_proxy"] = server.url
                    started = time.monotonic()
                    state = check_for_updates(paths, automatic=True, raise_on_error=False)
                    elapsed = time.monotonic() - started
                self.assertEqual("check_failed", state.error_code)
                self.assertIn("longer than", state.error_message)
                self.assertLess(elapsed, 2.0)

    def test_release_tag_must_be_a_short_ascii_version(self):
        cases = {
            # str.isdigit() accepts these, but int() rejects the first and the
            # second exceeds its digit limit; the third is Devanagari 1.0.0.
            "superscript digit": "v\u00b2.0.0",
            "overlong number": "v" + "9" * 5000,
            "non-ASCII digits": "v\u0967.\u0966.\u0966",
        }
        for name, tag in cases.items():
            with self.subTest(name):
                paths = self._paths()
                self._write_config(paths)
                routes = {REPO_PATH: json_reply({"archived": False}), RELEASE_PATH: json_reply({**RELEASE, "tag_name": tag})}
                with LocalMetadataServer(routes):
                    state = check_for_updates(paths, automatic=True, raise_on_error=False)
                self.assertEqual("check_failed", state.error_code)
                self.assertIn("not a supported version", state.error_message)
                self.assertEqual("", state.latest_version)

    def test_unforeseen_failure_while_handling_a_reply_is_recorded(self):
        paths = self._paths()
        self._write_config(paths)
        routes = {REPO_PATH: json_reply({"archived": False}), RELEASE_PATH: json_reply(RELEASE)}
        with LocalMetadataServer(routes), patch("loha.update._compare_versions", side_effect=RuntimeError("unforeseen")):
            state = check_for_updates(paths, automatic=True, raise_on_error=False)
        self.assertEqual("check_failed", state.error_code)
        self.assertIn("unforeseen", state.error_message)
        self.assertEqual("check_failed", json.loads(paths.update_state_file.read_text())["error_code"])

    def test_fields_are_cleaned_before_they_are_validated(self):
        fallback = {"version": "9.9.9", "published_at": "\x1b"}
        cases = {
            "required field of control characters only": (
                {REPO_PATH: json_reply({"archived": True}), "/update.json": json_reply(fallback)},
                "missing `published_at`",
            ),
            "tag of control characters only": (
                {REPO_PATH: json_reply({"archived": False}), RELEASE_PATH: json_reply({**RELEASE, "tag_name": "\x1b"})},
                "(empty)",
            ),
        }
        for name, (routes, message) in cases.items():
            with self.subTest(name):
                paths = self._paths()
                self._write_config(paths, fallback_url="https://fallback.invalid/update.json")
                with LocalMetadataServer(routes):
                    state = check_for_updates(paths, automatic=True, raise_on_error=False)
                self.assertEqual("check_failed", state.error_code)
                self.assertIn(message, state.error_message)

    def test_null_or_non_string_fields_count_as_missing(self):
        for value in (None, 1, ["v9.9.9"]):
            with self.subTest(value=value):
                paths = self._paths()
                self._write_config(paths, fallback_url="https://fallback.invalid/update.json")
                fallback = {"version": "9.9.9", "published_at": value}
                routes = {REPO_PATH: json_reply({"archived": True}), "/update.json": json_reply(fallback)}
                with LocalMetadataServer(routes):
                    state = check_for_updates(paths, automatic=True, raise_on_error=False)
                self.assertIn("missing `published_at`", state.error_message)

                paths = self._paths()
                self._write_config(paths)
                routes = {REPO_PATH: json_reply({"archived": False}), RELEASE_PATH: json_reply({**RELEASE, "tag_name": value})}
                with LocalMetadataServer(routes):
                    state = check_for_updates(paths, automatic=True, raise_on_error=False)
                self.assertIn("(empty)", state.error_message)

                paths = self._paths()
                self._write_config(paths)
                routes = {REPO_PATH: json_reply({"archived": False}), RELEASE_PATH: json_reply({**RELEASE, "html_url": value})}
                with LocalMetadataServer(routes):
                    state = check_for_updates(paths, automatic=True, raise_on_error=False)
                self.assertEqual(("", ""), (state.error_code, state.release_notes_url))

    def test_control_characters_from_the_network_never_reach_the_state(self):
        hostile = "a" + CONTROL_CHARACTERS + "b"
        release = {"tag_name": "v9.9.9", "published_at": "2026" + hostile, "html_url": "https://x.invalid/" + hostile}
        cases = {
            "release fields": {REPO_PATH: json_reply({"archived": False}), RELEASE_PATH: json_reply(release)},
            "error text": {REPO_PATH: json_reply({"archived": False}), RELEASE_PATH: json_reply({"tag_name": hostile})},
        }
        for name, routes in cases.items():
            with self.subTest(name):
                paths = self._paths()
                self._write_config(paths)
                with LocalMetadataServer(routes):
                    state = check_for_updates(paths, automatic=True, raise_on_error=False)
                stored = json.loads(paths.update_state_file.read_text(encoding="utf-8"))
                for field, value in stored.items():
                    if isinstance(value, str):
                        self.assertFalse(has_control_character(value), (field, value))
                for value in (state.published_at, state.release_notes_url, state.error_message):
                    self.assertFalse(has_control_character(value), value)
                self.assertIn("ab", state.error_message or state.release_notes_url)

    def test_check_for_updates_skips_automatic_run_when_lock_is_held(self):
        paths = self._paths()
        self._write_config(paths)
        cached = write_update_state(
            paths,
            UpdateState(current_version=__version__, checked_at_epoch=123, source="github"),
        )
        with update_check_lock(paths, timeout_seconds=0.0) as acquired:
            self.assertTrue(acquired)
            with patch("loha.update._github_repo_status") as github_mock:
                state = check_for_updates(paths, automatic=True, raise_on_error=False)
        self.assertEqual(cached.checked_at_epoch, state.checked_at_epoch)
        self.assertFalse(github_mock.called)

    def test_a_manual_check_while_another_runs_exits_as_busy_like_the_control_lock(self):
        paths = self._paths()
        self._write_config(paths)
        with update_check_lock(paths, timeout_seconds=0.0) as acquired:
            self.assertTrue(acquired)
            output = io.StringIO()
            with patch("loha.update._github_repo_status") as github_mock, patch(
                "loha.cli.Paths.for_host", return_value=paths
            ), patch("loha.cli.require_root"), redirect_stdout(output):
                status = main(["--json", "update", "check"])
        self.assertFalse(github_mock.called)
        self.assertEqual(4, status)
        error = json.loads(output.getvalue())["error"]
        self.assertEqual(("lock", "Another update check is already running."), (error["category"], error["message"]))

    def test_spawn_background_auto_check_uses_silent_subprocess(self):
        inherited = {
            "PATH": "/home/operator/bin:/usr/bin",
            "HTTPS_PROXY": "http://proxy.invalid:3128",
            "SSL_CERT_FILE": "/home/operator/ca.pem",
            "PYTHONPATH": "/home/operator/lib",
            "LOHA_LANG": "zh_CN",
        }
        with patch.dict(os.environ, inherited, clear=True), patch("loha.update.subprocess.Popen") as popen_mock:
            self.assertTrue(spawn_background_auto_check())
        args, kwargs = popen_mock.call_args
        argv = args[0]
        # The child's output is discarded, so an argument loha no longer
        # accepts would only make every background check fail unseen.
        parsed = build_parser().parse_args(argv[argv.index("loha.cli") + 1:])
        self.assertEqual(("update", "check", True, True), (parsed.command, parsed.subcommand, parsed.auto, parsed.quiet))
        # The check uses the fixed layout, like every other command.
        self.assertEqual(["update", "check", "--auto", "--quiet"], argv[argv.index("loha.cli") + 1:])
        self.assertIsNotNone(kwargs["stdin"])
        self.assertIsNotNone(kwargs["stdout"])
        self.assertIsNotNone(kwargs["stderr"])
        # The caller's proxy, CA bundle and other settings stay out of a
        # process nobody watches.
        self.assertEqual({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}, kwargs["env"])

    def test_update_lock_is_stable_and_independent_from_run_dir_cleanup(self):
        paths = self._paths()
        with update_check_lock(paths, timeout_seconds=0.1) as acquired:
            self.assertTrue(acquired)
            lock_file = paths.update_lock_file
            self.assertNotEqual(paths.run_dir, lock_file.parent)
            inode = lock_file.stat().st_ino
        self.assertTrue(lock_file.exists())
        self.assertEqual(inode, lock_file.stat().st_ino)

if __name__ == "__main__":
    unittest.main()
