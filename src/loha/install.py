import argparse
import errno
import os
import shutil
import stat
import sys
from contextlib import nullcontext, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple, Optional, Sequence, Tuple

from .constants import LOHA_NFT_TABLE_NAME
from .locks import control_lock, remove_lock_directory
from .environment import RuntimeEnvironment
from .exceptions import (
    ApplyError,
    LohaError,
    PrivilegeError,
)
from .i18n import (
    RuntimeI18N,
    configured_locale,
    error_text,
    resolve_locale_directory,
    runtime_translate as _t,
)
from .input_parsing import InputValidationError, parse_yes_no, read_answer
from .models import (
    InstallStepResult,
    LocalizedMessage,
    Paths,
)
from .privilege import require_root
from .rollback import rescue_dir_names
from .secure_fs import (
    fsync_directory,
    read_private_bytes,
    remove_children_except,
    remove_empty_directory,
    remove_path,
    require_trusted_path,
    require_trusted_tree,
    with_marker,
)
from .system import (
    COMMAND_ERRORS,
    NFT_APPLY_TIMEOUT_SECONDS,
    STATUS_OBSERVATION_TIMEOUT_SECONDS,
    SubprocessSystemAdapter,
    SystemAdapter,
    nft_table_missing,
)
from . import service_manager
from .startup import wrapper_script
from .system_features import (
    IP_FORWARD_KEY,
    sysctl_key_to_runtime_name,
)
from .setup import (
    apply_setup,
    plan_setup,
    SetupPlan,
    ensure_or_show_directory,
    print_error,
    remove_or_show_path,
    remove_or_show_shared_file,
    step_error,
    step_ok,
    write_or_show_shared_file,
)
from .setup_prompts import (
    catalog_i18n,
    prepare_interactive_stdin,
    read_config_option,
    setup_i18n,
)


# The release keys release/verify/get.txt and release/verify/verify-tag.txt
# read by default: the key of the identity they name and the revocation list.
RELEASE_KEY_FILES = ("loha-release-2026.allowed_signers", "loha-release-2026.fingerprint", "revoked")


@dataclass(frozen=True)
class _InstallSources:
    package_dir: Path
    locale_dir: Path
    keys_dir: Path

    @property
    def precheck_assets(self) -> Tuple[Tuple[str, Path], ...]:
        return tuple(
            [
                (f"package:{name}", self.package_dir / name)
                for name in ("install.py", "cli.py", "loader.py", "startup.py")
            ]
            + [(f"locale:{name}", self.locale_dir / name) for name in ("en_US.toml", "zh_CN.toml")]
            + [(f"keys:{name}", self.keys_dir / name) for name in RELEASE_KEY_FILES]
        )


def _resolve_install_sources(
    package_dir: Path = Path(__file__).resolve().parent, layout: Optional[Paths] = None
) -> _InstallSources:
    """The package this installer runs from and the catalogs and release keys that go with it.

    A source tree keeps them in src/loha, locales and release/keys; an installed
    package, <prefix>/lib/loha-port-forwarder/loha, has the catalogs in
    <prefix>/share/loha/locales and the keys where its layout puts them below
    <prefix>. The layout is the one Paths gives for package_dir unless given.
    """
    if package_dir.parent.name == "src":
        root = package_dir.parent.parent
        sources = _InstallSources(package_dir, root / "locales", root / "release" / "keys")
    else:
        prefix = package_dir.parents[2]
        layout = layout or Paths.for_host(package_dir)
        keys_dir = prefix / layout.keys_dir.relative_to(layout.prefix)
        sources = _InstallSources(package_dir, prefix / "share" / "loha" / "locales", keys_dir)
    missing = tuple(label for label, path in sources.precheck_assets if not path.is_file())
    if missing:
        raise ApplyError(f"Install source assets are incomplete: {', '.join(missing)}")
    return sources


def _install_trees(sources: _InstallSources, paths: Paths) -> Tuple[Tuple[Path, Path], ...]:
    """Each source tree and the installed tree it replaces, in the order they are replaced."""
    return (
        (sources.package_dir, paths.package_root / "loha"),
        (sources.locale_dir, paths.locale_dir),
        (sources.keys_dir, paths.keys_dir),
    )


# The names, beside each installed tree, of its new copy before it goes in and
# of the installed tree once moved aside.  They are fixed, not unique, so the
# next install, which the control lock keeps from running at the same time,
# finds what an interrupted one left; the directories holding them belong to
# LOHA alone, and an uninstall removes them whole.
_STAGED_PREFIX = ".loha-new-"
_ASIDE_PREFIX = ".loha-old-"


def _beside(target: Path, prefix: str) -> Path:
    return target.with_name(prefix + target.name)


def _settle_interrupted(target: Path, *, owner: int) -> None:
    """Undo what an interrupted install left beside target, so a failure now leaves a whole tree in place.

    A tree moved aside goes back only when target is missing and it is a
    real directory; a link or file there is removed as itself.  The tree in
    place is never removed.
    """

    remove_path(_beside(target, _STAGED_PREFIX), owner=owner)
    aside = _beside(target, _ASIDE_PREFIX)
    if os.path.isdir(aside) and not os.path.islink(aside) and not _path_exists(target):
        os.rename(aside, target)
        fsync_directory(target.parent)
    else:
        remove_path(aside, owner=owner)


def _put_back(moved: Sequence[Path]) -> Optional[Tuple[Path, Path, OSError]]:
    """Move the installed trees back after a failed swap; return the first move that failed and its error."""

    failure = None
    for target in reversed(moved):
        aside, staged = _beside(target, _ASIDE_PREFIX), _beside(target, _STAGED_PREFIX)
        # The new tree goes back to its staged name, then the installed one into place.
        moves = [] if _path_exists(staged) else [(target, staged)]
        if _path_exists(aside):
            moves.append((aside, target))
        for source, destination in moves:
            try:
                os.rename(source, destination)
                fsync_directory(destination.parent)
            except OSError as exc:
                failure = failure or (source, destination, exc)
                break
    return failure


def _replace_trees(trees: Sequence[Tuple[Path, Path]], *, owner: int, i18n: RuntimeI18N) -> InstallStepResult:
    """Put each source tree in place of its target; when any step fails, keep the installed trees.

    Every tree is first copied beside its target, so a failed copy never
    touches the installed program.  Each installed tree is then renamed aside
    and its copy renamed in: rename cannot replace a non-empty directory, so
    a process killed between the two leaves the target missing, and the next
    install renames it back.  The trees are swapped one after another, not
    at once, so the same kill can also leave new code with the old catalogs.
    """

    for _source, target in trees:
        require_trusted_path(target.parent, owner=owner)
        _settle_interrupted(target, owner=owner)
    moved: list[Path] = []
    try:
        for source, target in trees:
            shutil.copytree(source, _beside(target, _STAGED_PREFIX))
            _make_public(_beside(target, _STAGED_PREFIX))
        for _source, target in trees:
            moved.append(target)
            # Moves a symbolic link there, dangling or not, as the link.
            if _path_exists(target):
                os.rename(target, _beside(target, _ASIDE_PREFIX))
            os.rename(_beside(target, _STAGED_PREFIX), target)
        # Make the renames durable before the trees they replace are gone.
        for parent in dict.fromkeys(target.parent for _source, target in trees):
            fsync_directory(parent)
    except BaseException as exc:
        failure = _put_back(moved)
        for _source, target in trees:
            # What is left is only a copy, which the next install removes first.
            with suppress(OSError):
                remove_path(_beside(target, _STAGED_PREFIX), owner=owner)
        if not isinstance(exc, OSError):
            raise
        if failure is not None:
            source, destination, restore_exc = failure
            return step_error(
                "install.deploy.restore_failed",
                "Deploying the program files failed: {error}, and moving {source} to {destination} failed: "
                "{restore_error}. Run the install again: before it copies anything, it moves back a previous "
                "copy whose target is missing and removes the rest.",
                error=error_text(i18n, exc),
                source=str(source),
                destination=str(destination),
                restore_error=error_text(i18n, restore_exc),
            )
        return step_error(
            "install.deploy.kept",
            "Deploying the program files failed: {error}. The installed program files are unchanged.",
            error=error_text(i18n, exc),
        )
    for _source, target in trees:
        remove_path(_beside(target, _ASIDE_PREFIX), owner=owner)
    return step_ok()


def _make_public(top: Path) -> None:
    """Give a copied tree 0755 directories and 0644 files, and write them to disk.

    Every user runs loha and reads the catalogs and release keys, but
    copytree keeps the source's modes, which are whatever umask the source
    was unpacked under, such as 0600 under umask 077.  Each entry is synced
    before the tree is renamed into place, as a rename can reach the disk
    before the data it names, leaving empty files after a power loss.
    """

    _publish(top)
    for directory, subdirectories, files in os.walk(top, onerror=_raise):
        for name in (*subdirectories, *files):
            _publish(Path(directory, name))


def _publish(entry: Path) -> None:
    # copytree copies what a link points to, and the source tree may hold no
    # link, so anything but a directory or regular file is not expected.
    # O_NOFOLLOW refuses a link that appears all the same; O_NONBLOCK keeps
    # open from waiting on a FIFO.
    mode = os.lstat(entry).st_mode
    if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
        raise OSError(errno.EINVAL, "not a regular file or directory", str(entry))
    descriptor = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        os.fchmod(descriptor, 0o755 if stat.S_ISDIR(mode) else 0o644)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _raise(error: OSError) -> None:
    raise error


def _directory_within(inner: Path, outer: Path) -> bool:
    """Whether inner is outer or lies below it, after resolving symbolic links.

    Aliases that resolve() cannot see, such as a bind mount of the same
    directory, are not detected.
    """
    inner, outer = inner.resolve(), outer.resolve()
    return inner == outer or outer in inner.parents


def _install_sources_overlap_error(sources: _InstallSources, paths: Paths) -> Optional[LocalizedMessage]:
    """Refuse an install whose copy step would delete its own source.

    Deployment moves each target directory aside, puts the copy in its place
    and deletes the old one. The installed loha-install finds its sources in
    the installed package and locales, which are those same targets, so
    installing from it would delete its own source and leave this process
    importing whichever program happens to be in place.
    """
    for source, target in _install_trees(sources, paths):
        if _directory_within(target, source) or _directory_within(source, target):
            return LocalizedMessage(
                "install.sources_overlap",
                "The install source {source} overlaps the install target {target}, so installing would "
                "delete the files being installed. Nothing was changed. To reinstall or upgrade, run the "
                "installer from a verified release archive; to remove LOHA, run `loha-install --uninstall`.",
                values={"source": str(source), "target": str(target)},
            )
    return None


def _untrusted_install_source_error(
    sources: _InstallSources, paths: Paths, i18n: RuntimeI18N
) -> Optional[LocalizedMessage]:
    """Refuse to install from a tree that anyone but root could change.

    Root runs what is copied from here, and the copy happens after this
    process has already loaded its own modules, so a file or directory
    another user can write would let that user swap the content in between.
    """
    try:
        for top in (sources.package_dir, sources.locale_dir, sources.keys_dir):
            require_trusted_tree(top, owner=paths.owner_uid)
    except OSError as exc:
        # UnsafePathError, or a directory in the tree that cannot be read.
        return LocalizedMessage(
            "install.sources_unsafe",
            "Refusing to install from {source}: {error}. Nothing was changed. Install from a directory "
            "that only root can change, such as the root-owned stage that release/verify/root-install.txt creates; see "
            "the privileged install step in the manual.",
            values={"source": str(sources.package_dir), "error": error_text(i18n, exc)},
        )
    return None


def _print_install_incomplete(i18n: RuntimeI18N) -> None:
    """No rollback; say the install is incomplete and how to converge."""

    print(
        _t(
            i18n,
            "install.incomplete",
            "Installation did not complete. Run the same install command again to finish it, "
            "or run `loha-install --uninstall` to remove LOHA.",
        )
    )


def _path_exists(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def _confirm_yes_no(prompt: str, *, i18n: RuntimeI18N) -> bool:
    """Ask a yes/no question whose empty answer is no."""
    while True:
        raw = read_answer(prompt)
        try:
            return parse_yes_no(raw, default=False)
        except InputValidationError:
            print(_t(i18n, "common.invalid_choice", "Invalid choice."))


def _deploy_install_files(
    paths: Paths,
    *,
    dry_run: bool,
    i18n: RuntimeI18N,
    sources: _InstallSources,
) -> InstallStepResult:
    try:
        for directory in (
            paths.cli_wrapper.parent,
            paths.loader_wrapper.parent,
            paths.package_root.parent,
            # copytree creates implicit parents with the caller's umask.
            # This public code directory must remain traversable even when
            # installation or reinstallation runs with umask 077.
            paths.share_dir,
            paths.locale_dir.parent,
            paths.systemd_unit_dir,
        ):
            ensure_or_show_directory(directory, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid, tighten=False)
        ensure_or_show_directory(paths.package_root, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid)
        if dry_run:
            for source, target in _install_trees(sources, paths):
                print(_t(i18n, "install.dry_run.copy", "[dry-run] copy {src} -> {dst}", src=source, dst=target))
        else:
            result = _replace_trees(_install_trees(sources, paths), owner=paths.owner_uid, i18n=i18n)
            if not result.ok:
                return result
        for wrapper, module in (
            (paths.cli_wrapper, "loha.cli"),
            (paths.loader_wrapper, "loha.loader"),
            (paths.installer_wrapper, "loha.install"),
        ):
            write_or_show_shared_file(
                wrapper,
                with_marker(wrapper_script(paths.package_root, sys.executable, module)),
                dry_run=dry_run,
                i18n=i18n,
                owner=paths.owner_uid,
                mode=0o755,
            )
        write_or_show_shared_file(
            paths.service_unit,
            with_marker(service_manager.unit_text(paths)),
            dry_run=dry_run,
            i18n=i18n,
            owner=paths.owner_uid,
        )
    except OSError as exc:
        return step_error(
            "install.deploy.failed",
            "Install filesystem deployment failed: {error}",
            error=error_text(i18n, exc),
        )
    return step_ok()


def _run_nft_cleanup_command(adapter: SystemAdapter, command: str) -> Optional[str]:
    """Run ``nft <command>``, such as "destroy table ip loha_port_forwarder"; return the failure."""
    try:
        result = adapter.run(["nft", *command.split()], check=False, timeout_seconds=NFT_APPLY_TIMEOUT_SECONDS)
    except COMMAND_ERRORS as exc:
        return f"nft {command}: {exc}"
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "command failed"
        return f"nft {command}: {detail}"
    return None


def _verify_uninstall_nft_table_absent(adapter: SystemAdapter) -> Optional[str]:
    command = ["nft", "list", "table", "ip", LOHA_NFT_TABLE_NAME]
    try:
        result = adapter.run(command, check=False, timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS)
    except COMMAND_ERRORS as exc:
        return f"nft table absence verification failed: {exc}"
    if result.returncode == 0:
        return f"nft table ip {LOHA_NFT_TABLE_NAME} is still present after cleanup"
    detail = result.stderr.strip() or result.stdout.strip()
    if nft_table_missing(detail):
        return None
    return f"nft table absence verification failed: {detail or 'unknown nft error'}"


def _remove_payload_directories(paths: Paths, *, dry_run: bool, i18n: RuntimeI18N) -> None:
    """Remove LOHA-only payload directories; call after their files are removed."""

    for directory in paths.uninstall_payload_dirs:
        if dry_run:
            print(
                _t(
                    i18n,
                    "install.dry_run.remove_empty_dir",
                    "[dry-run] remove {path} if empty",
                    path=directory,
                )
            )
            continue
        # A directory holding foreign files is kept; a successful uninstall's
        # summary reports it.  A symbolic link here is removed as the link,
        # whether or not its target is empty.
        remove_empty_directory(directory, owner=paths.owner_uid)


def _remove_installation_payload(paths: Paths, *, dry_run: bool, i18n: RuntimeI18N) -> InstallStepResult:
    """Remove the program files that the installed loha-install does not run from."""

    try:
        for target in paths.uninstall_program_files:
            remove_or_show_shared_file(target, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid)
        _remove_payload_directories(paths, dry_run=dry_run, i18n=i18n)
    except OSError as exc:
        return _uninstall_remove_failed(i18n, exc)
    return step_ok()


def _remove_runtime_dir_and_installer(
    paths: Paths, *, dry_run: bool, i18n: RuntimeI18N
) -> Tuple[InstallStepResult, Optional[Tuple[Path, ...]]]:
    """Remove /run/loha, then loha-install, then the directories it runs from.

    The installed loha-install needs the program directory and the message
    catalogs in the share directory, so both go last: until loha-install is
    removed, a failed step is finished by running the installed uninstall
    again.  When a step after that fails, the second value names the
    directories still there, which only a release archive or a manual
    removal can clear; it is empty when neither is left, and None while
    loha-install is still there.
    """

    try:
        remove_or_show_path(paths.run_dir, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid)
        for installer in paths.uninstall_installer_files:
            remove_or_show_shared_file(installer, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid)
    except OSError as exc:
        return _uninstall_remove_failed(i18n, exc), None
    try:
        for directory in paths.uninstall_last_dirs:
            remove_or_show_path(directory, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid)
    except OSError as exc:
        left = tuple(directory for directory in paths.uninstall_last_dirs if _path_exists(directory))
        return _uninstall_remove_failed(i18n, exc), left
    return step_ok(), None


def _uninstall_remove_failed(i18n: RuntimeI18N, exc: BaseException) -> InstallStepResult:
    return step_error(
        "install.uninstall.remove_failed",
        "Failed to remove installed LOHA files: {error}",
        error=error_text(i18n, exc),
    )


def _uninstall_tuning_files(paths: Paths) -> Tuple[Path, ...]:
    """LOHA kernel tuning files, all derived from loha.conf, in the order the uninstall removes them.

    The sysctl files come last, so a run that fails removing one leaves a
    sysctl file behind and the retry still reloads the host's sysctl
    configuration.
    """

    return (paths.conntrack_modprobe, paths.forwarding_sysctl, paths.conntrack_sysctl)


# What an uninstall without --purge keeps in /etc/loha, for a reinstall to
# reuse; the rollback rescue directories are kept with them, since they may
# hold the only copy of a configuration a failed rollback replaced.
_USER_DATA_NAMES = frozenset({"loha.conf", "rules.conf", "history"})


def _remove_generated_config(paths: Paths, *, dry_run: bool, i18n: RuntimeI18N) -> None:
    """Remove what LOHA generated in /etc/loha and keep the user data; remove the directory once it is empty."""

    kept = _USER_DATA_NAMES.union(rescue_dir_names(paths.etc_dir))
    if dry_run:
        names = os.listdir(paths.etc_dir) if paths.etc_dir.is_dir() else []
        for name in names:
            if name not in kept:
                remove_or_show_path(paths.etc_dir / name, dry_run=True, i18n=i18n, owner=paths.owner_uid)
        return
    if remove_children_except(paths.etc_dir, kept, owner=paths.owner_uid):
        remove_empty_directory(paths.etc_dir, owner=paths.owner_uid)


def _remove_uninstall_data(
    paths: Paths,
    *,
    remove_config_data: bool,
    dry_run: bool,
    i18n: RuntimeI18N,
) -> InstallStepResult:
    try:
        if remove_config_data:
            remove_or_show_path(paths.etc_dir, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid)
        else:
            _remove_generated_config(paths, dry_run=dry_run, i18n=i18n)
        for target in _uninstall_tuning_files(paths):
            remove_or_show_shared_file(target, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid)
    except OSError as exc:
        return _uninstall_remove_failed(i18n, exc)
    return step_ok()


def _stop_uninstall_service(
    paths: Paths,
    adapter: SystemAdapter,
    *,
    dry_run: bool,
    i18n: RuntimeI18N,
) -> list[str]:
    """Ask systemd to stop the unit; return the failures.

    systemd runs the loader for stop, so this is the one uninstall step that
    runs without the control lock.  Whether the service really stopped is
    checked afterwards, under the lock.
    """

    unit_name = paths.service_unit.name
    if dry_run:
        print(_t(i18n, "install.dry_run.stop", "[dry-run] systemctl stop {unit}", unit=unit_name))
        print(_t(i18n, "install.dry_run.disable", "[dry-run] systemctl disable {unit}", unit=unit_name))
        return []
    if not service_manager.available(adapter):
        return ["Missing 'systemctl' command"]
    error = service_manager.cleanup_action(adapter, "stop", unit_name)
    return [error] if error else []


def _remove_uninstall_nft_table(adapter: SystemAdapter, *, dry_run: bool, i18n: RuntimeI18N) -> list[str]:
    """Delete LOHA's table and confirm it is gone; return the failures."""

    if not dry_run and not adapter.command_exists("nft"):
        return ["Missing 'nft' command"]
    try:
        commands = adapter.nft_table_reset_commands("ip", LOHA_NFT_TABLE_NAME)
    except COMMAND_ERRORS as exc:
        return [f"nft table reset probe failed: {exc}"]
    if dry_run:
        for command in commands:
            print(_t(i18n, "install.dry_run.nft_command", "[dry-run] nft {command}", command=command))
        return []
    failures = []
    for command in commands:
        error = _run_nft_cleanup_command(adapter, command)
        if error:
            failures.append(error)
    error = _verify_uninstall_nft_table_absent(adapter)
    if error:
        failures.append(error)
    return failures


def _reload_uninstall_sysctl(adapter: SystemAdapter) -> Optional[str]:
    """Reload host-wide sysctl configuration after LOHA-owned file cleanup."""

    if not adapter.command_exists("sysctl"):
        return "Missing 'sysctl' command"
    try:
        result = adapter.run(["sysctl", "-e", "--system"], check=False)
    except COMMAND_ERRORS as exc:
        return f"sysctl -e --system: {exc}"
    if result.returncode != 0:
        details = [f"exit status {result.returncode}"]
        for stream_name, output in (("stdout", result.stdout), ("stderr", result.stderr)):
            if output.strip():
                details.append(f"{stream_name}: {output.rstrip()}")
        return "sysctl -e --system: " + "; ".join(details)
    if result.stdout.strip():
        print(result.stdout.rstrip())
    if result.stderr.strip():
        print(result.stderr.rstrip(), file=sys.stderr)
    return None


# is_root defaults to False to fail closed: only main knows the caller's root state.
def cmd_install(
    args: argparse.Namespace,
    paths: Paths,
    *,
    adapter: Optional[SystemAdapter] = None,
    is_root: bool = False,
    source_root: Optional[Path] = None,
) -> int:
    adapter = SubprocessSystemAdapter() if adapter is None else adapter
    # Read before anything is written, so a refused --config leaves the host unchanged.
    config_option = read_config_option(args.config, owner=paths.owner_uid) if args.config is not None else None
    i18n = setup_i18n(paths, non_interactive=args.non_interactive, config_option=config_option)
    if source_root is None:
        sources = _resolve_install_sources(layout=paths)
    else:
        # An injected tree is taken as given: unlike _resolve_install_sources,
        # this does not check that the assets are complete here; the
        # prechecks below still check them.
        sources = _InstallSources(source_root / "src" / "loha", source_root / "locales", source_root / "release" / "keys")
    source_error = _install_sources_overlap_error(sources, paths) or _untrusted_install_source_error(
        sources, paths, i18n
    )
    if source_error is not None:
        print_error(i18n, source_error)
        return 1
    # Every question is asked before anything is written, so cancelling
    # leaves the host unchanged.
    planned = plan_setup(
        paths,
        adapter,
        i18n,
        non_interactive=args.non_interactive,
        dry_run=args.dry_run,
        is_root=is_root,
        config_option=config_option,
        assets=sources.precheck_assets,
        installing=True,
    )
    if not isinstance(planned, SetupPlan):
        return planned
    try:
        if args.dry_run:
            print(_t(i18n, "install.dry_run.notice", "[dry-run] filesystem changes were not applied"))
        # The program files go in under the lock on their own; the setup then
        # takes the lock again to write the configuration, so another command
        # can run in between.  A dry run writes nothing, not even the lock.
        with nullcontext() if args.dry_run else control_lock(paths):
            result = _deploy_install_files(paths, dry_run=args.dry_run, i18n=i18n, sources=sources)
        if result.ok:
            result = apply_setup(paths, adapter, i18n, planned, dry_run=args.dry_run)
        if not result.ok:
            print_error(i18n, result.failure_message())
            _print_install_incomplete(i18n)
            return 1
        print(_t(i18n, "install.completed", "Installation files are in place."))
        return 0
    except (Exception, KeyboardInterrupt):
        _print_install_incomplete(i18n)
        raise


@dataclass(frozen=True)
class _UninstallPlan:
    remove_config_data: bool
    tuning_files: Tuple[Path, ...]
    reloads_sysctl: bool

    def tuning_file_list(self) -> str:
        return ", ".join(str(path) for path in self.tuning_files)


def _rescue_dir_list(paths: Paths) -> str:
    return ", ".join(str(paths.etc_dir / name) for name in rescue_dir_names(paths.etc_dir))


def _print_uninstall_plan(paths: Paths, plan: _UninstallPlan, *, dry_run: bool, i18n: RuntimeI18N) -> None:
    """List what this uninstall will do before anything changes."""

    if dry_run:
        print(_t(i18n, "install.uninstall.plan.header_dry_run", "Uninstall plan (dry run; nothing will be changed):"))
    else:
        print(_t(i18n, "install.uninstall.plan.header", "Uninstall plan:"))
    lines = [
        _t(
            i18n,
            "install.uninstall.plan.runtime",
            "Stop and disable loha.service and remove the nftables table ip loha_port_forwarder; port forwarding and LOHA forward filtering stop immediately.",
        ),
        # Run from the package's prerm, the uninstall leaves the program
        # files and the unit to dpkg, which removes them once it returns.
        _t(
            i18n,
            "install.uninstall.plan.program_package",
            "Remove the drop-in directory loha.service.d; dpkg removes the program files and the loha.service unit afterwards.",
        )
        if paths.package_managed
        else _t(i18n, "install.uninstall.plan.program", "Remove the LOHA program files, the loha.service unit and its drop-in directory loha.service.d."),
    ]
    if plan.tuning_files:
        lines.append(
            _t(
                i18n,
                "install.uninstall.plan.tuning",
                "Remove the LOHA kernel tuning files: {files}.",
                files=plan.tuning_file_list(),
            )
        )
    else:
        lines.append(_t(i18n, "install.uninstall.plan.no_tuning", "No LOHA kernel tuning files are present."))
    if plan.reloads_sysctl:
        lines.append(
            _t(
                i18n,
                "install.uninstall.plan.sysctl_reload",
                "Run `sysctl -e --system` once to reload the system-wide sysctl configuration; runtime parameters that LOHA does not manage may also change. If it fails, the uninstall warns and continues.",
            )
        )
    lines.append(
        _t(
            i18n,
            "install.uninstall.plan.runtime_values",
            "Runtime values that LOHA set, such as net.ipv4.ip_forward, rp_filter, and nf_conntrack_max, stay in effect until reboot; the conntrack hash size stays until the nf_conntrack module is reloaded or the host reboots. LOHA does not record or restore the values from before installation.",
        )
    )
    if plan.remove_config_data:
        lines.append(
            _t(
                i18n,
                "install.uninstall.plan.delete_data",
                "Permanently delete the user data in {path} (loha.conf, rules.conf, history/).",
                path=paths.etc_dir,
            )
        )
    else:
        lines.append(
            _t(
                i18n,
                "install.uninstall.plan.keep_data",
                "Keep the user data in {path} (loha.conf, rules.conf, history/); a reinstall reuses it and regenerates the tuning files.",
                path=paths.etc_dir,
            )
        )
        rescue_dirs = _rescue_dir_list(paths)
        if rescue_dirs:
            lines.append(
                _t(
                    i18n,
                    "install.uninstall.plan.keep_rescue",
                    "Keep the rollback rescue directories {dirs}.",
                    dirs=rescue_dirs,
                )
            )
    lines.append(
        _t(
            i18n,
            "install.uninstall.plan.delete_locks",
            "Delete the lock directory {path} once the uninstall has released its lock, unless another process still holds a lock in it.",
            path=paths.lock_dir,
        )
        if plan.remove_config_data
        else _t(i18n, "install.uninstall.plan.keep_locks", "Keep the lock directory {path}.", path=paths.lock_dir)
    )
    for line in lines:
        print(f"  - {line}")


def _confirm_uninstall_plan(
    paths: Paths,
    *,
    purge: bool,
    non_interactive: bool,
    dry_run: bool,
    i18n: RuntimeI18N,
) -> Optional[_UninstallPlan]:
    """Settle the user-data decision, show the plan, and confirm it; None means cancelled."""

    remove_config_data = purge
    if not purge and not non_interactive:
        remove_config_data = _confirm_yes_no(
            _t(
                i18n,
                "install.uninstall.data_prompt",
                "Delete all user configuration data ({path})? [y/N]: ",
                path=paths.etc_dir,
            ),
            i18n=i18n,
        )
    tuning_files = tuple(path for path in _uninstall_tuning_files(paths) if _path_exists(path))
    plan = _UninstallPlan(
        remove_config_data=remove_config_data,
        tuning_files=tuning_files,
        # Removing a file does not reset what it set; only a reload hands its
        # keys back to the host's own configuration.
        reloads_sysctl=paths.forwarding_sysctl in tuning_files or paths.conntrack_sysctl in tuning_files,
    )
    _print_uninstall_plan(paths, plan, dry_run=dry_run, i18n=i18n)
    if not non_interactive and not _confirm_yes_no(
        _t(i18n, "install.uninstall.proceed_prompt", "Proceed with the uninstall? [y/N]: "),
        i18n=i18n,
    ):
        print(_t(i18n, "common.cancelled", "Cancelled."))
        return None
    return plan


class _UninstallResult(NamedTuple):
    status: int
    # Directories still on the host after loha-install was removed.
    left_without_installer: Optional[Tuple[Path, ...]] = None
    sysctl_reload_failed: bool = False


_UNINSTALL_FAILED = _UninstallResult(1)


# Uninstall makes one call without the control lock: systemctl stop, because
# systemd runs the loader for it and the loader takes the lock itself.  Every
# irreversible step (disable, deleting the table, the files and the runtime
# state) comes after the final lock has confirmed, first and whatever the stop
# reported, that the service is not running and the saved configuration and
# rules are the ones read before the stop, so no other command acted in
# between; and until that lock is released no other command can write.
def _run_uninstall_operation(
    args: argparse.Namespace, paths: Paths, plan: _UninstallPlan, adapter: Optional[SystemAdapter] = None
) -> _UninstallResult:
    adapter = SubprocessSystemAdapter() if adapter is None else adapter
    i18n = setup_i18n(paths, non_interactive=True)
    if args.dry_run:
        failures = (
            _stop_uninstall_service(paths, adapter, dry_run=True, i18n=i18n)
            + _remove_uninstall_nft_table(adapter, dry_run=True, i18n=i18n)
        )
        if failures:
            _print_runtime_cleanup_failure(i18n, "; ".join(failures))
            return _UNINSTALL_FAILED
        result = _remove_uninstall_files(paths, adapter, plan, dry_run=True, i18n=i18n)
        if result.status == 0 and plan.remove_config_data and _path_exists(paths.lock_dir):
            remove_or_show_path(paths.lock_dir, dry_run=True, i18n=i18n, owner=paths.owner_uid)
        print(_t(i18n, "install.dry_run.notice", "[dry-run] filesystem changes were not applied"))
        return result
    with control_lock(paths):
        saved_before_stop = _saved_files(paths)
    service_failures = _stop_uninstall_service(paths, adapter, dry_run=False, i18n=i18n)
    # Everything from here changes LOHA's state without running the loader, so
    # it all happens under one hold of the control lock.
    with control_lock(paths):
        changed = _changed_since_uninstall_began(paths, adapter, saved_before_stop)
        if changed:
            # The service is still running, or another command installed,
            # started or changed LOHA after the stop.  Nothing is disabled,
            # deleted or recorded.
            _print_runtime_cleanup_failure(i18n, "; ".join(service_failures + [changed]))
            return _UNINSTALL_FAILED
        disable_error = service_manager.cleanup_action(adapter, "disable", paths.service_unit.name)
        failures = (
            service_failures
            + ([disable_error] if disable_error else [])
            + _remove_uninstall_nft_table(adapter, dry_run=False, i18n=i18n)
        )
        if failures:
            _print_runtime_cleanup_failure(i18n, "; ".join(failures))
            return _UNINSTALL_FAILED
        # Still under the same lock: a command that runs once it is released
        # finds either a complete LOHA or none at all.
        return _remove_uninstall_files(paths, adapter, plan, dry_run=False, i18n=i18n)


def _remove_uninstall_files(
    paths: Paths, adapter: SystemAdapter, plan: _UninstallPlan, *, dry_run: bool, i18n: RuntimeI18N
) -> _UninstallResult:
    """Remove LOHA's files once its runtime is gone.

    Each step removes what is still at its fixed path and skips what is
    already gone, so running the uninstall again after a failure finishes it.
    """

    data_result = _remove_uninstall_data(paths, remove_config_data=plan.remove_config_data, dry_run=dry_run, i18n=i18n)
    if not data_result.ok:
        print_error(i18n, data_result.failure_message())
        return _UNINSTALL_FAILED
    sysctl_error = None
    if plan.reloads_sysctl and dry_run:
        print(_t(i18n, "install.dry_run.sysctl", "[dry-run] sysctl -e --system"))
    elif plan.reloads_sysctl:
        # LOHA's own files are gone, so a failure comes from the rest of the
        # host's configuration; failing here would leave LOHA half removed,
        # and the package's removal refused, over files LOHA does not own.
        sysctl_error = _reload_uninstall_sysctl(adapter)
        if sysctl_error:
            print(
                _t(
                    i18n,
                    "install.uninstall.sysctl_reload_warning",
                    "WARNING: {error}. The uninstall continues; the values LOHA set stay until reboot, or until you fix the reported problem and run `sudo sysctl -e --system`.",
                    error=sysctl_error,
                )
            )
    # The ruleset the loader last loaded; the table is gone, so do not leave
    # it on disk looking current if a later step fails.  The rest of /run/loha
    # goes with the directory.
    remove_or_show_path(paths.debug_ruleset_file, dry_run=dry_run, i18n=i18n, owner=paths.owner_uid)
    payload_result = _remove_installation_payload(paths, dry_run=dry_run, i18n=i18n)
    if not payload_result.ok:
        print_error(i18n, payload_result.failure_message())
    # Reload the manager's unit definitions every time the unit is gone, a
    # repeated uninstall included: an earlier run may have removed the unit
    # and failed before the manager forgot it, and the reload is idempotent.
    if dry_run:
        print(_t(i18n, "install.dry_run.daemon_reload", "[dry-run] systemctl daemon-reload"))
    elif payload_result.ok or not _path_exists(paths.service_unit):
        error = service_manager.reload_definitions(
            adapter, unit=paths.service_unit.name, unit_removed=paths.uninstall_removes_unit
        )
        if error:
            _print_runtime_cleanup_failure(i18n, error)
            return _UNINSTALL_FAILED
    if not payload_result.ok:
        return _UNINSTALL_FAILED
    last_result, left = _remove_runtime_dir_and_installer(paths, dry_run=dry_run, i18n=i18n)
    if not last_result.ok:
        print_error(i18n, last_result.failure_message())
        return _UninstallResult(1, left)
    return _UninstallResult(0, sysctl_reload_failed=sysctl_error is not None)


def _print_runtime_cleanup_failure(i18n: RuntimeI18N, error: str) -> None:
    print_error(
        i18n,
        LocalizedMessage(
            "install.uninstall.runtime_cleanup_failed",
            "Uninstall runtime cleanup failed: {error}",
            values={"error": error},
        ),
    )


def _saved_files(paths: Paths) -> Tuple[bytes, bytes]:
    """loha.conf and rules.conf as bytes, empty when absent.

    The uninstall only compares them, so a loha.conf it could not parse,
    one that is not UTF-8 for example, does not stop it.
    """
    return read_private_bytes(paths.loha_conf), read_private_bytes(paths.rules_conf)


def _changed_since_uninstall_began(
    paths: Paths, adapter: SystemAdapter, saved_before_stop: Tuple[bytes, bytes]
) -> Optional[str]:
    """Why the uninstall must stop, when another command acted after it stopped the service.

    The service is stopped without the control lock, so an install, a start
    or a configuration change can land before the cleanup takes the lock.
    The queries here never run the loader.  Must be called under the lock.
    """

    unit_name = paths.service_unit.name
    if not service_manager.available(adapter):
        return f"cannot confirm that {unit_name} stopped; nothing was removed, run the uninstall again"
    try:
        active = service_manager.is_active(adapter, unit_name)
    except COMMAND_ERRORS as exc:
        return f"cannot confirm that {unit_name} stopped ({exc}); nothing was removed, run the uninstall again"
    if active is None and service_manager.unit_loaded(adapter, unit_name) is False:
        # A repeated uninstall finds no unit at all, which is not running either.
        active = False
    if active is not False:
        state = "still running" if active else "in an unknown state"
        return f"{unit_name} is {state}; nothing was removed, run the uninstall again"
    if _saved_files(paths) != saved_before_stop:
        return "the configuration changed while uninstalling; nothing was removed, run the uninstall again"
    return None


def _read_uninstall_ip_forward(adapter: SystemAdapter) -> Optional[str]:
    """Read ip_forward once after the global reload.

    The read writes nothing and never changes the uninstall result; a failed
    read is reported as unknown.
    """

    try:
        return adapter.read_sysctl_value(sysctl_key_to_runtime_name(IP_FORWARD_KEY)).strip()
    except COMMAND_ERRORS:
        return None


def _summary_gone(paths: Paths, plan: _UninstallPlan, i18n: RuntimeI18N) -> list[str]:
    gone = [
        _t(
            i18n,
            "install.uninstall.summary.gone_runtime_package",
            "the nftables table ip loha_port_forwarder, the drop-in directory loha.service.d, and runtime metadata; loha.service is stopped and disabled",
        )
        if paths.package_managed
        else _t(
            i18n,
            "install.uninstall.summary.gone_runtime",
            "loha.service, the nftables table ip loha_port_forwarder, the LOHA program files, and runtime metadata",
        )
    ]
    if plan.tuning_files:
        gone.append(
            _t(
                i18n,
                "install.uninstall.summary.gone_tuning",
                "LOHA kernel tuning files: {files}",
                files=plan.tuning_file_list(),
            )
        )
    if not _path_exists(paths.etc_dir):
        gone.append(_t(i18n, "install.uninstall.summary.gone_data", "user data in {path}", path=paths.etc_dir))
    if not _path_exists(paths.lock_dir):
        gone.append(_t(i18n, "install.uninstall.summary.gone_locks", "lock directory {path}", path=paths.lock_dir))
    return gone


def _summary_kept(paths: Paths, locks_left: Optional[str], i18n: RuntimeI18N) -> list[str]:
    """What is still on the host; ``locks_left`` is the item for a lock directory a purge could not delete."""
    kept = []
    if paths.package_managed:
        kept.append(
            _t(
                i18n,
                "install.uninstall.summary.kept_package_files",
                "the program files and the loha.service unit, which dpkg removes next; apt purge also deletes {etc_dir} and {lock_dir}",
                etc_dir=paths.etc_dir,
                lock_dir=paths.lock_dir,
            )
        )
    if _path_exists(paths.etc_dir):
        kept.append(
            _t(
                i18n,
                "install.uninstall.summary.kept_data",
                "user data in {path} (loha.conf, rules.conf, history/)",
                path=paths.etc_dir,
            )
        )
    rescue_dirs = _rescue_dir_list(paths)
    if rescue_dirs:
        kept.append(
            _t(i18n, "install.uninstall.summary.kept_rescue", "rollback rescue directories: {dirs}", dirs=rescue_dirs)
        )
    if locks_left is not None:
        kept.append(locks_left)
    elif _path_exists(paths.lock_dir):
        kept.append(_t(i18n, "install.uninstall.summary.kept_locks", "lock directory {path}", path=paths.lock_dir))
    for directory in paths.uninstall_payload_dirs:
        if _path_exists(directory):
            kept.append(
                _t(
                    i18n,
                    "install.uninstall.summary.kept_foreign_dir",
                    "{path}, because it contains files that LOHA did not install",
                    path=directory,
                )
            )
    return kept


def _summary_state(
    plan: _UninstallPlan, result: _UninstallResult, ip_forward: Optional[str], i18n: RuntimeI18N
) -> list[str]:
    state = []
    if result.sysctl_reload_failed:
        state.append(
            _t(
                i18n,
                "install.uninstall.summary.sysctl_reload_failed",
                "reloading the global sysctl configuration (`sysctl -e --system`) failed, see the warning above",
            )
        )
    elif plan.reloads_sysctl:
        state.append(
            _t(
                i18n,
                "install.uninstall.summary.sysctl_reloaded",
                "the global sysctl configuration was reloaded (`sysctl -e --system`); runtime parameters that LOHA does not manage may have changed",
            )
        )
    if ip_forward is None:
        state.append(
            _t(
                i18n,
                "install.uninstall.summary.ip_forward_unknown",
                "net.ipv4.ip_forward could not be read; this does not affect the uninstall result",
            )
        )
    elif ip_forward == "1":
        state.append(
            _t(
                i18n,
                "install.uninstall.summary.ip_forward_enabled",
                "net.ipv4.ip_forward = 1: IPv4 forwarding is still enabled",
            )
        )
    else:
        state.append(
            _t(i18n, "install.uninstall.summary.ip_forward_value", "net.ipv4.ip_forward = {value}", value=ip_forward)
        )
    state.append(
        _t(
            i18n,
            "install.uninstall.summary.runtime_values",
            "other runtime values that LOHA set stay until reboot; the conntrack hash size stays until the nf_conntrack module is reloaded or the host reboots",
        )
    )
    return state


def _print_ip_forward_notice(i18n: RuntimeI18N) -> None:
    """What to do about forwarding that is still on once LOHA, and its forward filtering, are gone."""

    for key, default in (
        (
            "install.uninstall.ip_forward_after_reboot",
            "LOHA's forwarding configuration is no longer on this system. After a reboot, the value is decided by the remaining system configuration (0 if nothing else enables it). If you are unsure what this parameter does, rebooting is the recommended way to return to that value.",
        ),
        (
            "install.uninstall.ip_forward_disable_now",
            "To turn forwarding off now, run `sysctl -w net.ipv4.ip_forward=0`, but first make sure nothing on this host depends on forwarding, such as Docker, a VPN, or virtualization.",
        ),
        (
            "install.uninstall.ip_forward_exposure",
            "If this host is still connected to more than one network and has no other firewall, act soon: LOHA's forward filtering was removed together with its nftables table.",
        ),
    ):
        print(_t(i18n, key, default))


def _print_uninstall_summary(
    paths: Paths,
    plan: _UninstallPlan,
    result: _UninstallResult,
    ip_forward: Optional[str],
    locks_left: Optional[str],
    i18n: RuntimeI18N,
) -> None:
    """Report the state after a successful uninstall from facts only.

    ``locks_left`` is the summary item for a lock directory a purge kept, None otherwise.
    """

    if paths.package_managed:
        print(_t(i18n, "install.uninstall.completed_package", "The LOHA uninstall has finished."))
    else:
        print(_t(i18n, "install.uninstall.completed", "LOHA has been removed from the system."))
    for heading, items in (
        (_t(i18n, "install.uninstall.summary.gone", "No longer on this system:"), _summary_gone(paths, plan, i18n)),
        (_t(i18n, "install.uninstall.summary.kept", "Still on this system:"), _summary_kept(paths, locks_left, i18n)),
        (_t(i18n, "install.uninstall.summary.state", "Current state:"), _summary_state(plan, result, ip_forward, i18n)),
    ):
        # A purge can leave nothing behind, and an empty heading would suggest otherwise.
        if not items:
            continue
        print(heading)
        for item in items:
            print(f"  - {item}")
    if ip_forward == "1":
        _print_ip_forward_notice(i18n)


def _remove_lock_directory_after_purge(paths: Paths, i18n: RuntimeI18N) -> Optional[str]:
    """Delete the lock directory once LOHA is gone; return the summary item for it if it is still there.

    LOHA is already fully removed, so a lock directory left behind is
    reported on stderr and in the summary but does not fail the uninstall.
    A held lock and a failed deletion are told apart, since only the first
    is cleared by waiting for a process to exit.
    """

    path = paths.lock_dir
    try:
        if remove_lock_directory(paths):
            return None
    except (OSError, LohaError) as exc:
        error = error_text(i18n, exc)
        warning = _t(
            i18n,
            "install.uninstall.locks_failed_warning",
            "WARNING: the lock directory {path} could not be deleted: {error}.",
            path=path,
            error=error,
        )
        item = _t(
            i18n,
            "install.uninstall.summary.kept_locks_failed",
            "lock directory {path}, which could not be deleted: {error}; fix the reported problem, then delete it with `sudo rm -r {path}`",
            path=path,
            error=error,
        )
    else:
        warning = _t(
            i18n,
            "install.uninstall.locks_busy_warning",
            "WARNING: the lock directory {path} was not deleted: another process holds a lock in it.",
            path=path,
        )
        item = _t(
            i18n,
            "install.uninstall.summary.kept_locks_busy",
            "lock directory {path}, not deleted: another process holds a lock in it; delete it with `sudo rm -r {path}` once no LOHA process is left",
            path=path,
        )
    print(warning, file=sys.stderr)
    return item


def cmd_uninstall(args: argparse.Namespace, paths: Paths, *, adapter: Optional[SystemAdapter] = None) -> int:
    adapter = SubprocessSystemAdapter() if adapter is None else adapter
    i18n = setup_i18n(paths, non_interactive=True)
    dry_run = args.dry_run
    plan = _confirm_uninstall_plan(
        paths,
        purge=args.purge,
        non_interactive=args.non_interactive,
        dry_run=dry_run,
        i18n=i18n,
    )
    if plan is None:
        return 130
    result = _run_uninstall_operation(args, paths, plan, adapter)
    if dry_run:
        return result.status
    if result.status == 0:
        locks_left = _remove_lock_directory_after_purge(paths, i18n) if plan.remove_config_data else None
        _print_uninstall_summary(paths, plan, result, _read_uninstall_ip_forward(adapter), locks_left, i18n)
    elif result.left_without_installer:
        print(
            _t(
                i18n,
                "install.uninstall.incomplete_without_installer",
                "Uninstall is not complete, and loha-install is no longer installed; the program files still left "
                "are {paths}. Remove them by hand, or run the uninstall again from a verified release archive "
                "with --uninstall, as described in the manual.",
                paths=", ".join(str(path) for path in result.left_without_installer),
            )
        )
    elif result.left_without_installer is not None:
        # The step that failed left nothing behind, so there is nothing to run again.
        print(
            _t(
                i18n,
                "install.uninstall.incomplete_nothing_left",
                "Uninstall is not complete, but loha-install and the directories it ran from are already gone, "
                "so no program files are left to remove.",
            )
        )
    else:
        print(
            _t(
                i18n,
                "install.uninstall.incomplete",
                "Uninstall is not complete. Fix the reported problem, then run the same command again to retry.",
            )
        )
    return result.status


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loha-install",
        description="Install, upgrade or uninstall LOHA. Requires root.",
        epilog=(
            "Exit status: 0 success; 1 the operation failed or is incomplete; 2 invalid arguments; "
            "7 root privileges are required; 130 cancelled."
        ),
    )
    parser.add_argument(
        "-y",
        "--non-interactive",
        action="store_true",
        help=(
            "do not prompt: install with the --config, saved or detected configuration, or uninstall without "
            "asking for confirmation. Required without a terminal."
        ),
    )
    parser.add_argument(
        "--config",
        type=Path,
        metavar="PATH",
        help=(
            "start from this loha.conf instead of /etc/loha/loha.conf or detected values; it must be "
            "a regular file owned by root and not writable by group or others, not a symbolic link, "
            "in a directory only root can change"
        ),
    )
    parser.add_argument("--dry-run", action="store_true", help="print the complete plan without changing the host")
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help=(
            "remove LOHA and its system integration; loha.conf, rules.conf and history/ are kept "
            "unless --purge is given or you confirm deleting them at the prompt"
        ),
    )
    parser.add_argument(
        "--purge",
        action="store_true",
        help=(
            "with --uninstall, also delete all of /etc/loha, the rollback rescue directories included, "
            "and then the lock directory /etc/.loha-locks unless another process still holds a lock in it"
        ),
    )
    return parser


def _entry_environment(environment: Optional[RuntimeEnvironment]) -> RuntimeEnvironment:
    """The one place the installer checks root, resolves the layout and gets the host adapter."""
    if environment is not None:
        environment.require_root()
        return environment
    require_root()
    return RuntimeEnvironment(paths=Paths.for_host(), adapter=SubprocessSystemAdapter(), is_root=True)


def main(argv: Optional[Sequence[str]] = None, *, environment: Optional[RuntimeEnvironment] = None) -> int:
    """Run the installer; ``environment`` replaces the host's layout, adapter and root check."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.purge and not args.uninstall:
        parser.error("--purge requires --uninstall")
    if args.config is not None and args.uninstall:
        parser.error("--config cannot be used with --uninstall")
    try:
        environment = _entry_environment(environment)
    except PrivilegeError:
        runtime = catalog_i18n(resolve_locale_directory())
        print(
            _t(runtime, "common.root_required", "LOHA management commands require root privileges."),
            file=sys.stderr,
        )
        return 7
    paths = environment.paths
    runtime = catalog_i18n(
        resolve_locale_directory(paths), requested_locale=configured_locale(paths.loha_conf)
    )
    try:
        prepare_interactive_stdin(non_interactive=args.non_interactive, runtime=runtime)
        if args.uninstall:
            return cmd_uninstall(args, paths, adapter=environment.adapter)
        return cmd_install(
            args,
            paths,
            adapter=environment.adapter,
            is_root=environment.is_root,
            source_root=environment.install_source_root,
        )
    except KeyboardInterrupt:
        print(_t(runtime, "common.cancelled", "Cancelled."))
        return 130
    # OSError covers the paths LOHA refuses (UnsafePathError, UnmarkedFileError)
    # and failed reads and writes, UnicodeDecodeError a file that is not UTF-8,
    # so they end in a message instead of a traceback, as in the loha command.
    except (LohaError, OSError, UnicodeDecodeError) as exc:
        print(_t(runtime, "common.error", "ERROR: {message}", message=error_text(runtime, exc)))
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
