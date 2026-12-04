"""Build the Debian package from a git archive of a LOHA release.

Usage: python3 -I scripts/build_deb.py ARCHIVE OUTDIR

ARCHIVE is the output of `git archive` for one commit, such as the archive
that release/verify/verify-tag.txt writes; nothing else is read. The package
holds byte-for-byte copies of the archive's modules, message catalogs,
release keys and LICENSE; the wrappers and the unit come from the archive's
own code, so the package and the source installer write the same ones. The
same archive built with the same dpkg-deb and xz library gives the same
package bytes, whatever the umask, the clock or the order the files were
unpacked in.

Prints the path of the package. Exit status: 0 built; 1 failed, leaving no
package; 2 invalid arguments. Needs a Python 3.11 or newer whose tarfile has
the data extraction filter (3.11.4 and later, or a distribution backport) and
dpkg-deb 1.19.0 or newer.
"""
import hashlib
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import Dict, List, Sequence, Tuple

PACKAGE = "loha-port-forwarder"
INTERPRETER = "/usr/bin/python3"
CONTROL_FIELDS = (
    ("Architecture", "all"),
    ("Maintainer", "ZAIXIAN <hello@zaixian.com>"),
    ("Depends", "python3 (>= 3.11), nftables, iproute2, procps, systemd"),
    ("Section", "net"),
    ("Priority", "optional"),
    ("Homepage", "https://github.com/zaixiancom/loha-port-forwarder"),
)
DESCRIPTION = """\
Description: nftables port forwarder for single-host gateways
 LOHA forwards ports from a Linux host that faces the public network to
 virtual machines, containers and machines on its LAN, with one nftables
 table that each change replaces in a single transaction.
 .
 The package does not configure or start the service: run
 "sudo loha setup" after installing it.
"""
MAINTAINER_SCRIPTS = ("preinst", "postinst", "prerm", "postrm")

# Path in the package -> (content, mode).
Contents = Dict[PurePosixPath, Tuple[bytes, int]]


def _epoch(archive: tarfile.TarFile) -> int:
    """The newest member time: git archive gives every member the commit time."""
    members = archive.getmembers()
    if not members:
        raise ValueError("the archive is empty")
    return max(int(member.mtime) for member in members)


def _regular_files(directory: Path, *suffixes: str, names: Tuple[str, ...] = ()) -> List[Path]:
    """Every entry of directory, which must all be regular files with one of suffixes or one of names.

    Anything else fails the build, so a new subpackage or file kind cannot
    be left out of the package without anyone noticing.
    """
    entries = sorted(directory.iterdir())
    unexpected = [entry.name for entry in entries if entry.is_symlink() or not entry.is_file()
                  or (entry.suffix not in suffixes and entry.name not in names)]
    if unexpected:
        raise ValueError(f"{directory.name}/ holds entries the package does not know how to ship: {', '.join(unexpected)}")
    return entries


def _contents(source: Path) -> Tuple[str, Contents]:
    """The archive's version and what the package installs, from the archive's own code."""
    if "loha" in sys.modules:
        raise ValueError("the loha package is already imported; run this script with python3 -I")
    # Listed before the import below, and without bytecode, so nothing that
    # importing writes can reach the package.
    modules = _regular_files(source / "src" / "loha", ".py")
    catalogs = _regular_files(source / "locales", ".toml")
    keys = _regular_files(source / "release" / "keys", ".allowed_signers", ".fingerprint", names=("revoked",))
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(source / "src"))
    from loha.models import PACKAGE_ROOT, Paths
    from loha.service_manager import unit_text
    from loha.startup import wrapper_script
    from loha.version import __version__

    layout = Paths.for_host(PACKAGE_ROOT / "loha")
    if not layout.package_managed:
        raise ValueError("the archive's code does not give the package layout for its package directory")

    def packaged(path: Path) -> PurePosixPath:
        return PurePosixPath(path.relative_to("/"))

    contents: Contents = {}
    for module in modules:
        contents[packaged(layout.package_root / "loha" / module.name)] = (module.read_bytes(), 0o644)
    for catalog in catalogs:
        contents[packaged(layout.locale_dir / catalog.name)] = (catalog.read_bytes(), 0o644)
    for key in keys:
        contents[packaged(layout.keys_dir / key.name)] = (key.read_bytes(), 0o644)
    for wrapper, module_name in ((layout.cli_wrapper, "loha.cli"), (layout.loader_wrapper, "loha.loader")):
        text = wrapper_script(layout.package_root, INTERPRETER, module_name)
        contents[packaged(wrapper)] = (text.encode("utf-8"), 0o755)
    contents[packaged(layout.service_unit)] = (unit_text(layout).encode("utf-8"), 0o644)
    contents[PurePosixPath("usr/share/doc", PACKAGE, "copyright")] = ((source / "LICENSE").read_bytes(), 0o644)
    return __version__, contents


def _control(version: str, contents: Contents) -> bytes:
    # As dpkg-gencontrol counts it: each file rounded up to a whole KiB.
    installed_kib = sum(-(-len(data) // 1024) for data, _mode in contents.values())
    fields = [("Package", PACKAGE), ("Version", version), *CONTROL_FIELDS, ("Installed-Size", str(installed_kib))]
    return ("".join(f"{name}: {value}\n" for name, value in fields) + DESCRIPTION).encode("utf-8")


def _md5sums(contents: Contents) -> bytes:
    return "".join(
        f"{hashlib.md5(contents[path][0]).hexdigest()}  {path}\n" for path in sorted(contents, key=str)
    ).encode("utf-8")


def _write_stage(stage: Path, entries: Contents, epoch: int) -> None:
    """Write entries below stage with exactly their modes and the archive's time.

    Every mode is set explicitly, so the umask does not reach the package.
    Every time is set too: dpkg-deb only lowers times later than
    SOURCE_DATE_EPOCH, so leaving them would let the build clock in whenever
    it is behind the commit time.
    """
    directories = {stage}
    for path in sorted(entries, key=str):
        target = stage / path
        for parent in reversed(target.relative_to(stage).parents[:-1]):
            directory = stage / parent
            if directory not in directories:
                directory.mkdir()
                directories.add(directory)
        data, mode = entries[path]
        with open(target, "xb") as stream:
            stream.write(data)
        os.chmod(target, mode)
    for directory in directories:
        os.chmod(directory, 0o755)
    for target in [*(stage / path for path in entries), *directories]:
        os.utime(target, (epoch, epoch), follow_symlinks=False)


def build(archive_path: Path, output_dir: Path) -> Path:
    # Without the filter, extraction would honour absolute paths, links out of
    # the directory and device files in the archive.
    if not hasattr(tarfile, "data_filter"):
        raise ValueError("this Python's tarfile has no data extraction filter; use Python 3.11.4 or newer")
    with tempfile.TemporaryDirectory(prefix="loha-deb.") as raw_work:
        work = Path(raw_work)
        source = work / "source"
        source.mkdir()
        with tarfile.open(archive_path) as archive:
            epoch = _epoch(archive)
            archive.extractall(source, filter="data")
        version, contents = _contents(source)
        entries = dict(contents)
        entries[PurePosixPath("DEBIAN/control")] = (_control(version, contents), 0o644)
        entries[PurePosixPath("DEBIAN/md5sums")] = (_md5sums(contents), 0o644)
        for name in MAINTAINER_SCRIPTS:
            entries[PurePosixPath("DEBIAN", name)] = ((source / "packaging" / "deb" / name).read_bytes(), 0o755)
        stage = work / "stage"
        stage.mkdir()
        _write_stage(stage, entries, epoch)

        output = output_dir / f"{PACKAGE}_{version}_all.deb"
        if output.exists() or output.is_symlink():
            raise ValueError(f"{output} already exists")
        environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "SOURCE_DATE_EPOCH": str(epoch)}
        if "TMPDIR" in os.environ:
            environment["TMPDIR"] = os.environ["TMPDIR"]
        # The compressor and its level are given, not left to dpkg-deb's defaults.
        completed = subprocess.run(
            ["dpkg-deb", "--root-owner-group", "-Zxz", "-z6", "--build", str(stage), str(output)],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            output.unlink(missing_ok=True)
            raise ValueError(f"dpkg-deb failed: {completed.stderr.strip() or completed.stdout.strip()}")
        return output


def main(argv: Sequence[str]) -> int:
    if len(argv) != 2:
        print("usage: python3 -I scripts/build_deb.py ARCHIVE OUTDIR", file=sys.stderr)
        return 2
    try:
        print(build(Path(argv[0]), Path(argv[1])))
    except (OSError, ValueError, tarfile.TarError) as exc:
        print(f"build_deb.py: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
