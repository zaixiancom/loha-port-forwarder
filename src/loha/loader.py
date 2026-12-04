import argparse
import sys
from functools import partial
from tomllib import TOMLDecodeError
from typing import Callable, Optional, Sequence, Tuple, TypeVar

from . import conntrack_revoke
from .config import listen_addresses
from .control_tx import read_desired_state
from .capability import CapabilityResult, local_check_available, probe_capabilities, record_diagnosis
from .constants import LOHA_NFT_TABLE_NAME
from .environment import RuntimeEnvironment
from .exceptions import (
    ApplyError,
    CapabilityMissing,
    CommandTimeoutError,
    ConnectionsError,
    LohaError,
    PrivilegeError,
)
from .locks import ControlLock, control_lock
from .i18n import RuntimeI18N, build_runtime_i18n, build_runtime_i18n_for_paths, error_text, render_localized_message, resolve_locale_directory
from .models import DesiredStateSnapshot, LocalizedMessage, Paths, RenderedRuleset
from .nft_semantics import (
    NftDriftRecord,
    NftSemanticError,
    parse_nft_table_document,
    serialize_nft_drift_record,
    text_sha256,
    verify_nft_apply_evidence,
)
from .privilege import require_root
from .render import render_desired
from .runtime_binding import listen_local_check_warnings, missing_listen_ips
from .secure_fs import (
    ensure_private_directory,
    remove_path,
    remove_shared_file,
    write_private_text_atomic,
    write_shared_text_atomic,
)
from .system import SubprocessSystemAdapter, SystemAdapter
from .system_apply import (
    SYSCTL_CONFIG_KEYS,
    enable_kernel_forwarding,
    sync_system_features,
)
from .sysctl_readback import verify_managed_sysctl_values

_T = TypeVar("_T")


class LoaderService:
    def __init__(self, paths: Paths, adapter: SystemAdapter) -> None:
        self.paths = paths
        self.adapter = adapter

    def _full_table_reset_commands(self) -> Tuple[str, ...]:
        return self.adapter.nft_table_reset_commands("ip", LOHA_NFT_TABLE_NAME)

    def _local_check(self, desired: DesiredStateSnapshot) -> bool:
        """Probed afresh on each run in the fixed listen mode; the dynamic one requires C9 anyway."""
        return listen_addresses(desired.config) is None or local_check_available(self.adapter)

    def render(self, desired: DesiredStateSnapshot, *, local_check: bool) -> RenderedRuleset:
        """The ruleset the loader commits with or without the fixed mode's local-address check."""
        return render_desired(
            desired, listen_local_check=local_check, table_reset_commands=self._full_table_reset_commands()
        )

    def stop(self, *, runtime: Optional[RuntimeI18N] = None) -> str:
        with control_lock(self.paths):
            # Without the record, a status query cannot take the empty table for an applied one.
            remove_path(self.paths.nft_drift_file, owner=self.paths.owner_uid)
            reset_commands = self._full_table_reset_commands()
            if reset_commands:
                self.adapter.nft_apply("\n".join(reset_commands) + "\n")
        message = LocalizedMessage(
            "loader.apply.stop",
            "LOHA live rules removed successfully.",
        )
        return render_localized_message(message, runtime)

    def check(
        self,
        *,
        runtime: Optional[RuntimeI18N] = None,
        snapshot: Optional[DesiredStateSnapshot] = None,
    ) -> str:
        with control_lock(self.paths) as lock:
            desired = snapshot or read_desired_state(lock)
            rendered = self.render(desired, local_check=self._local_check(desired))
            self.adapter.nft_apply(rendered.full_ruleset, check_only=True)
        message = LocalizedMessage(
            "loader.apply.check",
            "Ruleset check succeeded; no runtime changes were made.",
        )
        return render_localized_message(message, runtime)

    def _apply_verified_nft(self, desired: DesiredStateSnapshot, local_check: bool) -> Tuple[str, Optional[str]]:
        """Commit the full table, verify the live listing, and return its drift hash and the listing."""
        rendered = self.render(desired, local_check=local_check)
        ensure_private_directory(self.paths.run_dir, owner=self.paths.owner_uid)
        try:
            expected = parse_nft_table_document(
                rendered.expected_nft_structure,
                "ip",
                LOHA_NFT_TABLE_NAME,
            )
            apply_echo = self._commit(
                lambda: self.adapter.nft_apply_with_evidence(rendered.full_ruleset),
                desired,
                local_check,
            )
            listing = self.adapter.nft_table_listing("ip", LOHA_NFT_TABLE_NAME)
            verified = verify_nft_apply_evidence(expected, apply_echo, listing)
        except NftSemanticError as exc:
            raise ApplyError(f"unable to verify LOHA nftables table semantics: {exc}") from exc
        write_private_text_atomic(
            self.paths.debug_ruleset_file, rendered.full_ruleset, owner=self.paths.owner_uid
        )
        return verified.verdict.observed_hash, listing

    def _commit(self, commit: Callable[[], _T], desired: DesiredStateSnapshot, local_check: bool) -> _T:
        """Commit the table; when nft refuses it, probe to name a missing capability.

        The live table is unchanged either way. A missing capability is
        reported as such; otherwise the original failure stands. The
        diagnosis is bookkeeping for doctor: failing to probe or to record it
        never hides nft's refusal, and never fails a commit nft accepted.
        """
        try:
            result = commit()
        except CommandTimeoutError:
            # nft did not refuse the table, it hung: probing would run it
            # again, under the lock, and could only read the hang as missing.
            raise
        except ApplyError as exc:
            try:
                probe = probe_capabilities(
                    self.adapter,
                    tcpmss=desired.config["ENABLE_TCPMSS_CLAMP"] == "on",
                    dynamic=listen_addresses(desired.config) is None,
                    local_check=local_check,
                )
            except (OSError, LohaError) as probe_exc:
                raise ApplyError(f"{exc} (capability diagnosis failed: {probe_exc})") from exc
            self._record_diagnosis(None if probe.ok else probe)
            if probe.ok:
                raise
            items = ", ".join(probe.missing) or "unknown"
            raise CapabilityMissing(
                f"capability_missing: {items} (kernel {probe.kernel}, {probe.nft or 'nft version unknown'}): {exc}",
                missing=probe.missing,
            ) from exc
        self._record_diagnosis(None)
        return result

    def _record_diagnosis(self, probe: Optional[CapabilityResult]) -> None:
        path = self.paths.capability_diagnosis_file
        try:
            record_diagnosis(path, probe, owner=self.paths.owner_uid)
        except OSError as exc:
            print(f"WARNING: cannot update the capability diagnosis {path}: {exc}", file=sys.stderr)

    def reconcile(self, *, runtime: Optional[RuntimeI18N] = None) -> str:
        """Run one complete startup/reload reconciliation in this process.

        The loader holds the control lock for the whole run; the CLI releases
        it before asking systemd to run the loader.  A killed loader releases
        it with its process, so the next run starts afresh.  The drift record
        is removed before anything changes and written only once every effect
        is verified, so a run that fails or is killed leaves none and the
        status query reports the runtime unsynced.  A pending request of
        ``loha reload --drop-connections`` is run in the same hold of the lock.
        """

        with control_lock(self.paths) as lock:
            desired = read_desired_state(lock)
            request = conntrack_revoke.claim_drop_request(lock, (desired.config_text, desired.rules_text))
            if request is None:
                local_check, _listing = self._reconcile_held(lock, desired)
            else:
                local_check = self._reconcile_dropping_connections(lock, desired, request)
        state = desired.config.as_dict()
        warnings = listen_local_check_warnings(state, local_check) + missing_listen_ips(state, self.adapter, local_check)[1]
        for warning in warnings:
            # For the journal; reload and start report the same from their own reading.
            print(render_localized_message(warning, runtime), file=sys.stderr)
        message = LocalizedMessage("loader.apply.full", "Full ruleset initialized successfully.")
        return render_localized_message(message, runtime)


    def _reconcile_held(self, lock: ControlLock, desired: DesiredStateSnapshot) -> Tuple[bool, Optional[str]]:
        """Apply and verify ``desired``; return the local-address check it loaded with and the verified listing."""
        remove_path(self.paths.nft_drift_file, owner=self.paths.owner_uid)
        sync_system_features(
            lock,
            desired.config,
            changed_keys=SYSCTL_CONFIG_KEYS,
            adapter=self.adapter,
            write_text=partial(write_shared_text_atomic, owner=self.paths.owner_uid),
            remove_path=partial(remove_shared_file, owner=self.paths.owner_uid),
        )
        local_check = self._local_check(desired)
        nft_hash, listing = self._apply_verified_nft(desired, local_check)
        # Forwarding goes on only now that the rules, including the
        # protection rules, are verified in the kernel; any earlier
        # failure leaves it as it was.  Then re-read every value to catch
        # overrides.
        enable_kernel_forwarding(self.adapter)
        verify_managed_sysctl_values(self.adapter, desired.config)
        write_private_text_atomic(
            self.paths.nft_drift_file,
            serialize_nft_drift_record(
                NftDriftRecord(
                    ruleset_sha256=text_sha256(render_desired(desired, listen_local_check=local_check).full_ruleset),
                    nft_sha256=nft_hash,
                    listen_local_check=local_check,
                )
            ),
            owner=self.paths.owner_uid,
        )
        return local_check, listing

    def _reconcile_dropping_connections(
        self, lock: ControlLock, desired: DesiredStateSnapshot, request: conntrack_revoke.DropRequest
    ) -> bool:
        """Reconcile, then drop the connections the table before it authorized and the new one does not.

        Both listings are read in this hold of the lock, so no other reload
        changes the table in between.  Without conntrack netlink nothing is
        changed and the reconcile fails; a drop that fails after the commit
        leaves the new rules in effect and the reconcile succeeds.  Either
        way the outcome is left for the requesting command.
        """
        try:
            ct = conntrack_revoke.probed_ctnetlink()
        except ConnectionsError as exc:
            conntrack_revoke.finish_drop_request(lock, request, conntrack_revoke.outcome_of(exc))
            raise
        try:
            before = self.adapter.nft_table_listing("ip", LOHA_NFT_TABLE_NAME)
            local_check, after = self._reconcile_held(lock, desired)
            try:
                dropped = conntrack_revoke.drop_between(ct, before, after)
            except ConnectionsError as exc:
                outcome = conntrack_revoke.outcome_of(exc)
                print(f"WARNING: {exc}", file=sys.stderr)
            else:
                outcome = {"code": None, "connections": dropped}
                print(
                    f"Dropped {dropped['deleted']} connections of {dropped['revoked_mappings']} removed mappings "
                    f"for process {request.requester_pid}",
                    file=sys.stderr,
                )
        finally:
            ct.close()
        conntrack_revoke.finish_drop_request(lock, request, outcome)
        return local_check


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loha-loader",
        description="Apply or remove LOHA's runtime state. loha.service runs it; use the loha command instead.",
        epilog=(
            "Exit status: 0 success; 1 failure; 2 invalid arguments; 7 root privileges are required."
        ),
    )
    parser.add_argument(
        "mode",
        choices=["reconcile", "check", "stop"],
        help=(
            "reconcile applies the saved configuration and rules; check validates them without applying; "
            "stop removes LOHA's nftables table"
        ),
    )
    return parser


def _entry_environment(environment: Optional[RuntimeEnvironment]) -> RuntimeEnvironment:
    """The one place the loader checks root, resolves the layout and gets the host adapter."""
    if environment is not None:
        environment.require_root()
        return environment
    require_root()
    return RuntimeEnvironment(paths=Paths.for_host(), adapter=SubprocessSystemAdapter(), is_root=True)


def main(argv: Sequence[str] | None = None, *, environment: Optional[RuntimeEnvironment] = None) -> int:
    """Run the loader; ``environment`` replaces the host's layout, adapter and root check."""
    args = build_parser().parse_args(argv)
    try:
        environment = _entry_environment(environment)
    except PrivilegeError as exc:
        # Missing or damaged catalogs leave the refusal in English, as in the loha command.
        try:
            text = build_runtime_i18n(resolve_locale_directory()).t("common.root_required", str(exc))
        except (LohaError, OSError, UnicodeDecodeError, TOMLDecodeError):
            text = str(exc)
        print(text, file=sys.stderr)
        return 7
    paths = environment.paths
    service = LoaderService(paths=paths, adapter=environment.adapter)
    runtime: Optional[RuntimeI18N] = None
    try:
        runtime = build_runtime_i18n_for_paths(paths)
        if args.mode == "stop":
            message = service.stop(runtime=runtime)
        elif args.mode == "reconcile":
            message = service.reconcile(runtime=runtime)
        elif args.mode == "check":
            message = service.check(runtime=runtime)
    # OSError covers the paths LOHA refuses (UnsafePathError, UnmarkedFileError)
    # and failed reads and writes, UnicodeDecodeError a file that is not UTF-8,
    # TOMLDecodeError a damaged message catalog, so they end in a message
    # instead of a traceback, as in the loha command; without the catalogs
    # the message is in English.
    except (LohaError, OSError, UnicodeDecodeError, TOMLDecodeError) as exc:
        if runtime is None:
            text = f"ERROR: {exc}"
        else:
            text = runtime.t("common.error", "ERROR: {message}", message=error_text(runtime, exc))
        print(text, file=sys.stderr)
        return 1
    print(message)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
