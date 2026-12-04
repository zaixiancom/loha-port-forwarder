import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from loha.models import PACKAGE_ROOT, Paths
from loha.service_manager import unit_text
from loha.version import __version__


REPO_ROOT = Path(__file__).resolve().parents[1]


class PackageLayoutTests(unittest.TestCase):
    def test_a_program_in_the_package_directory_gets_the_package_layout(self):
        # Decided on the resolved location, as the running module sees it.
        self.assertEqual(
            Paths.for_host(Path("/usr/lib/loha-port-forwarder/loha")),
            Paths.for_host(Path("/usr/lib/other/../loha-port-forwarder/loha")),
        )
        paths = Paths.for_host(Path("/usr/lib/loha-port-forwarder/loha"))
        self.assertEqual(
            {
                "etc_dir": Path("/etc/loha"),
                "run_dir": Path("/run/loha"),
                "package_root": Path("/usr/lib/loha-port-forwarder"),
                "locale_dir": Path("/usr/share/loha/locales"),
                "keys_dir": Path("/usr/share/loha-port-forwarder/keys"),
                "cli_wrapper": Path("/usr/bin/loha"),
                "loader_wrapper": Path("/usr/libexec/loha/loader.sh"),
                "service_unit": Path("/usr/lib/systemd/system/loha.service"),
                "service_dropin": Path("/etc/systemd/system/loha.service.d/host.conf"),
                "forwarding_sysctl": Path("/etc/sysctl.d/90-loha-forwarding.conf"),
                "conntrack_modprobe": Path("/etc/modprobe.d/loha-conntrack.conf"),
                "lock_dir": Path("/etc/.loha-locks"),
                # dpkg owns every program file: an uninstall removes only what loha setup wrote.
                "uninstall_program_files": (Path("/etc/systemd/system/loha.service.d/host.conf"),),
                "uninstall_payload_dirs": (Path("/etc/systemd/system/loha.service.d"),),
                "uninstall_installer_files": (),
                "uninstall_last_dirs": (),
                "other_install_markers": (),
            },
            {name: getattr(paths, name) for name in self._LAYOUT},
        )

    def test_a_program_anywhere_else_gets_the_source_install_layout(self):
        for package_dir in (
            Path("/usr/local/lib/loha-port-forwarder/loha"),
            REPO_ROOT / "src" / "loha",
            Path("/tmp/loha-source.abc/source/src/loha"),
            Path("/usr/lib/other/loha"),
            Path("/usr/lib/loha-port-forwarder/nested/loha"),
        ):
            with self.subTest(package_dir=package_dir):
                paths = Paths.for_host(package_dir)
                self.assertEqual(Paths(), paths)
                self.assertEqual(
                    {
                        "etc_dir": Path("/etc/loha"),
                        "run_dir": Path("/run/loha"),
                        "package_root": Path("/usr/local/lib/loha-port-forwarder"),
                        "locale_dir": Path("/usr/local/share/loha/locales"),
                        "keys_dir": Path("/usr/local/share/loha/keys"),
                        "cli_wrapper": Path("/usr/local/bin/loha"),
                        "loader_wrapper": Path("/usr/local/libexec/loha/loader.sh"),
                        "service_unit": Path("/etc/systemd/system/loha.service"),
                        "service_dropin": Path("/etc/systemd/system/loha.service.d/host.conf"),
                        "forwarding_sysctl": Path("/etc/sysctl.d/90-loha-forwarding.conf"),
                        "conntrack_modprobe": Path("/etc/modprobe.d/loha-conntrack.conf"),
                        "lock_dir": Path("/etc/.loha-locks"),
                        "uninstall_program_files": (
                            Path("/usr/local/bin/loha"),
                            Path("/usr/local/libexec/loha/loader.sh"),
                            Path("/etc/systemd/system/loha.service"),
                            Path("/etc/systemd/system/loha.service.d/host.conf"),
                        ),
                        "uninstall_payload_dirs": (
                            Path("/usr/local/libexec/loha"),
                            Path("/etc/systemd/system/loha.service.d"),
                        ),
                        "uninstall_installer_files": (Path("/usr/local/bin/loha-install"),),
                        "uninstall_last_dirs": (
                            Path("/usr/local/share/loha"),
                            Path("/usr/local/lib/loha-port-forwarder"),
                        ),
                        "other_install_markers": (
                            Path("/usr/lib/systemd/system/loha.service"),
                            Path("/usr/lib/loha-port-forwarder"),
                        ),
                    },
                    {name: getattr(paths, name) for name in self._LAYOUT},
                )

    def test_the_running_program_picks_its_layout_from_where_it_is(self):
        # This checkout is not the package directory.
        self.assertEqual(Paths(), Paths.for_host())

    _LAYOUT = (
        "etc_dir",
        "run_dir",
        "package_root",
        "locale_dir",
        "keys_dir",
        "cli_wrapper",
        "loader_wrapper",
        "service_unit",
        "service_dropin",
        "forwarding_sysctl",
        "conntrack_modprobe",
        "lock_dir",
        "uninstall_program_files",
        "uninstall_payload_dirs",
        "uninstall_installer_files",
        "uninstall_last_dirs",
        "other_install_markers",
    )


def _git_archive(destination: Path) -> Path:
    archive = destination / "source.tar"
    subprocess.run(["git", "-C", str(REPO_ROOT), "archive", "--format=tar", "-o", str(archive), "HEAD"], check=True)
    return archive


def _build(archive: Path, output_dir: Path, *, umask: int = 0o022, environment=None, python=sys.executable) -> Path:
    output_dir.mkdir()
    completed = subprocess.run(
        [str(python), "-I", str(REPO_ROOT / "scripts" / "build_deb.py"), str(archive), str(output_dir)],
        capture_output=True, text=True, umask=umask, env=environment, check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(f"build_deb.py failed: {completed.stderr}")
    return Path(completed.stdout.strip())


def _members(archive: Path, pattern: str) -> dict:
    """Archive members matching pattern (a directory and a suffix), by name."""
    directory, suffix = pattern.rsplit("/*", 1)
    with tarfile.open(archive) as tar:
        return {
            member.name: tar.extractfile(member).read()
            for member in tar.getmembers()
            if member.isfile() and member.name.rsplit("/", 1)[0] == directory and member.name.endswith(suffix)
        }


class PackageBuildTests(unittest.TestCase):
    """One package, built from this checkout's HEAD the way a release is built from its tag."""

    @classmethod
    def setUpClass(cls):
        cls.work = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.work)
        cls.archive = _git_archive(cls.work)
        cls.package = _build(cls.archive, cls.work / "first")
        cls.root = cls.work / "root"
        subprocess.run(["dpkg-deb", "-x", str(cls.package), str(cls.root)], check=True)
        cls.control = cls.work / "control"
        subprocess.run(["dpkg-deb", "-e", str(cls.package), str(cls.control)], check=True)
        with tarfile.open(cls.archive) as tar:
            cls.epoch = max(member.mtime for member in tar.getmembers())

    def test_the_package_is_named_for_its_version(self):
        self.assertEqual(f"loha-port-forwarder_{__version__}_all.deb", self.package.name)

    def test_a_second_build_of_the_same_archive_gives_the_same_bytes(self):
        # Another umask, the members unpacked in reverse order with some file
        # times older than the commit, and a stray SOURCE_DATE_EPOCH.
        repacked = self.work / "repacked.tar"
        with tarfile.open(self.archive) as source, tarfile.open(repacked, "w", format=tarfile.PAX_FORMAT) as target:
            members = source.getmembers()
            for index, member in enumerate(reversed(members)):
                data = source.extractfile(member) if member.isfile() else None
                if member.isfile() and index % 2:
                    member.mtime -= 86400
                target.addfile(member, data)
        environment = {**os.environ, "SOURCE_DATE_EPOCH": "1", "TZ": "Pacific/Kiritimati"}
        # And another path to the interpreter: the wrappers name /usr/bin/python3, not the build's.
        python = self.work / "python-elsewhere"
        python.symlink_to(sys.executable)
        second = _build(repacked, self.work / "second", umask=0o077, environment=environment, python=python)
        self.assertEqual(self.package.read_bytes(), second.read_bytes())

    def test_every_time_in_the_package_is_the_commit_time_even_one_after_the_build_clock(self):
        future = self.epoch + 10 * 365 * 86400
        retimed = self.work / "future.tar"
        with tarfile.open(self.archive) as source, tarfile.open(retimed, "w", format=tarfile.PAX_FORMAT) as target:
            for member in source.getmembers():
                member.mtime = future
                target.addfile(member, source.extractfile(member) if member.isfile() else None)
        package = _build(retimed, self.work / "future")
        data = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(package)], check=True, capture_output=True).stdout
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            self.assertEqual({future}, {member.mtime for member in tar.getmembers()})

    def test_the_package_members_are_xz_compressed(self):
        # An ar archive: an 8-byte magic, then a 60-byte header before each member.
        data = self.package.read_bytes()
        self.assertEqual(b"!<arch>\n", data[:8])
        names, offset = [], 8
        while offset < len(data):
            header = data[offset:offset + 60]
            names.append(header[:16].decode("ascii").rstrip().rstrip("/"))
            size = int(header[48:58].decode("ascii"))
            offset += 60 + size + size % 2
        self.assertEqual(["debian-binary", "control.tar.xz", "data.tar.xz"], names)

    def test_a_build_refuses_a_python_without_the_tar_data_filter(self):
        output = self.work / "no-filter"
        completed = self._build_status(self.archive, output, prelude="import tarfile\ndel tarfile.data_filter")
        self.assertEqual(1, completed.returncode, completed.stderr)
        self.assertIn("no data extraction filter", completed.stderr)
        self.assertEqual([], list(output.iterdir()))

    def _build_status(self, archive, output, *, prelude="", environment=None):
        """Run build_deb.py, after prelude when given; return the completed process."""
        output.mkdir()
        script = REPO_ROOT / "scripts" / "build_deb.py"
        command = [sys.executable, "-I", str(script)]
        if prelude:
            command = [sys.executable, "-I", "-c",
                       prelude + "\nimport runpy, sys\nsys.argv[0] = sys.argv[1]\ndel sys.argv[1]\n"
                       "runpy.run_path(sys.argv[0], run_name='__main__')\n", str(script)]
        return subprocess.run([*command, str(archive), str(output)], capture_output=True, text=True,
                              check=False, env=environment)

    def _archive_with(self, name, *members):
        """This checkout's archive with members (TarInfo, data) added."""
        archive = self.work / name
        with tarfile.open(self.archive) as source, tarfile.open(archive, "w", format=tarfile.PAX_FORMAT) as target:
            for member in source.getmembers():
                target.addfile(member, source.extractfile(member) if member.isfile() else None)
            for info, data in members:
                info.size = len(data)
                target.addfile(info, io.BytesIO(data))
        return archive

    def test_a_build_does_not_extract_a_member_outside_its_directory(self):
        # The build unpacks into <TMPDIR>/loha-deb.*/source, so this member
        # would land in TMPDIR itself.
        tmpdir = self.work / "escape-tmp"
        tmpdir.mkdir()
        archive = self._archive_with("escape.tar", (tarfile.TarInfo("../../escaped"), b"outside\n"))
        completed = self._build_status(archive, self.work / "escape-out", environment={**os.environ, "TMPDIR": str(tmpdir)})
        self.assertEqual(1, completed.returncode, completed.stderr)
        self.assertTrue(completed.stderr.startswith("build_deb.py: "), completed.stderr)
        self.assertEqual([], list(tmpdir.iterdir()))
        self.assertEqual([], list((self.work / "escape-out").iterdir()))

    def test_a_build_refuses_a_file_it_does_not_know_how_to_ship(self):
        # In release/keys only revoked goes without a key suffix.
        for name, member in (("loha", "src/loha/notes.txt"), ("keys", "release/keys/notes")):
            with self.subTest(member=member):
                archive = self._archive_with(f"extra-{name}.tar", (tarfile.TarInfo(member), b"notes\n"))
                completed = self._build_status(archive, self.work / f"extra-{name}-out")
                self.assertEqual(1, completed.returncode, completed.stderr)
                self.assertIn(f"{name}/ holds entries the package does not know how to ship: {member.rsplit('/', 1)[1]}",
                              completed.stderr)
                self.assertEqual([], list((self.work / f"extra-{name}-out").iterdir()))

    def test_a_failed_dpkg_deb_leaves_no_package(self):
        prelude = (
            "import subprocess\n"
            "def run(argv, **kwargs):\n"
            "    with open(argv[-1], 'wb') as partial:\n"
            "        partial.write(b'partial')\n"
            "    return subprocess.CompletedProcess(argv, 2, '', 'dpkg-deb: error: test failure')\n"
            "subprocess.run = run\n"
        )
        completed = self._build_status(self.archive, self.work / "dpkg-fails", prelude=prelude)
        self.assertEqual(1, completed.returncode, completed.stderr)
        self.assertIn("dpkg-deb failed: dpkg-deb: error: test failure", completed.stderr)
        self.assertEqual([], list((self.work / "dpkg-fails").iterdir()))

    def test_a_build_reports_an_input_that_is_not_an_archive(self):
        not_tar = self.work / "not-a-tar"
        not_tar.write_text("not an archive\n", encoding="utf-8")
        completed = self._build_status(not_tar, self.work / "not-tar-out")
        self.assertEqual(1, completed.returncode, completed.stderr)
        self.assertTrue(completed.stderr.startswith("build_deb.py: "), completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)

    def test_a_build_refuses_to_replace_an_existing_package(self):
        output = self.work / "again"
        _build(self.archive, output)
        completed = subprocess.run(
            [sys.executable, "-I", str(REPO_ROOT / "scripts" / "build_deb.py"), str(self.archive), str(output)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(1, completed.returncode)
        self.assertIn("already exists", completed.stderr)

    def test_the_listing_has_exactly_the_program_with_fixed_modes_owner_and_time(self):
        listing = subprocess.run(
            ["dpkg-deb", "-c", str(self.package)], capture_output=True, text=True, check=True,
            env={**os.environ, "TZ": "UTC"},
        ).stdout.splitlines()
        stamp = datetime.fromtimestamp(self.epoch, timezone.utc).strftime("%Y-%m-%d %H:%M")
        found = set()
        for line in listing:
            mode, owner, _size, day, minute, name = line.split(None, 5)
            self.assertEqual(("root/root", stamp), (owner, f"{day} {minute}"), line)
            found.add((mode, name))
        directories = (
            "./", "./usr/", "./usr/bin/", "./usr/lib/", "./usr/lib/loha-port-forwarder/",
            "./usr/lib/loha-port-forwarder/loha/", "./usr/lib/systemd/", "./usr/lib/systemd/system/",
            "./usr/libexec/", "./usr/libexec/loha/", "./usr/share/", "./usr/share/doc/",
            "./usr/share/doc/loha-port-forwarder/", "./usr/share/loha/", "./usr/share/loha/locales/",
            "./usr/share/loha-port-forwarder/", "./usr/share/loha-port-forwarder/keys/",
        )
        modules = [name.rsplit("/", 1)[1] for name in _members(self.archive, "src/loha/*.py")]
        catalogs = [name.rsplit("/", 1)[1] for name in _members(self.archive, "locales/*.toml")]
        self.assertIn("startup.py", modules)
        self.assertEqual(["en_US.toml", "zh_CN.toml"], sorted(catalogs))
        keys = [name.rsplit("/", 1)[1] for name in _members(self.archive, "release/keys/*")]
        self.assertEqual(["loha-release-2026.allowed_signers", "loha-release-2026.fingerprint", "revoked"], sorted(keys))
        self.assertEqual(
            {
                *(("drwxr-xr-x", name) for name in directories),
                ("-rwxr-xr-x", "./usr/bin/loha"),
                ("-rwxr-xr-x", "./usr/libexec/loha/loader.sh"),
                ("-rw-r--r--", "./usr/lib/systemd/system/loha.service"),
                ("-rw-r--r--", "./usr/share/doc/loha-port-forwarder/copyright"),
                *(("-rw-r--r--", f"./usr/lib/loha-port-forwarder/loha/{name}") for name in modules),
                *(("-rw-r--r--", f"./usr/share/loha/locales/{name}") for name in catalogs),
                *(("-rw-r--r--", f"./usr/share/loha-port-forwarder/keys/{name}") for name in keys),
            },
            found,
        )

    def test_the_control_fields(self):
        def field(name):
            return subprocess.run(
                ["dpkg-deb", "-f", str(self.package), name], capture_output=True, text=True, check=True
            ).stdout.strip()

        self.assertEqual(
            {
                "Package": "loha-port-forwarder",
                "Version": __version__,
                "Architecture": "all",
                "Maintainer": "ZAIXIAN <hello@zaixian.com>",
                "Depends": "python3 (>= 3.11), nftables, iproute2, procps, systemd",
                "Section": "net",
                "Priority": "optional",
                "Homepage": "https://github.com/zaixiancom/loha-port-forwarder",
                "Pre-Depends": "",
                "Recommends": "",
                "Conflicts": "",
                "Breaks": "",
                "Conffiles": "",
            },
            {name: field(name) for name in (
                "Package", "Version", "Architecture", "Maintainer", "Depends", "Section", "Priority", "Homepage",
                "Pre-Depends", "Recommends", "Conflicts", "Breaks", "Conffiles",
            )},
        )
        sizes = sum(-(-path.stat().st_size // 1024) for path in self.root.rglob("*") if path.is_file())
        self.assertEqual(str(sizes), field("Installed-Size"))
        self.assertFalse((self.control / "conffiles").exists())

    def test_the_program_files_are_the_archive_files_unchanged(self):
        for pattern, installed in (
            ("src/loha/*.py", "usr/lib/loha-port-forwarder/loha"),
            ("locales/*.toml", "usr/share/loha/locales"),
            ("release/keys/*", "usr/share/loha-port-forwarder/keys"),
        ):
            members = _members(self.archive, pattern)
            self.assertTrue(members, pattern)
            for name, data in members.items():
                self.assertEqual(data, (self.root / installed / name.rsplit("/", 1)[1]).read_bytes(), name)
        self.assertEqual((REPO_ROOT / "LICENSE").read_bytes(),
                         (self.root / "usr/share/doc/loha-port-forwarder/copyright").read_bytes())

    def test_the_unit_and_wrappers_run_the_packaged_program_with_the_system_python(self):
        unit = (self.root / "usr/lib/systemd/system/loha.service").read_text(encoding="utf-8")
        self.assertEqual(unit_text(Paths.for_host(PACKAGE_ROOT / "loha")), unit)
        self.assertIn("ExecStart=/usr/libexec/loha/loader.sh reconcile\n", unit)
        for wrapper, module in (("usr/bin/loha", "loha.cli"), ("usr/libexec/loha/loader.sh", "loha.loader")):
            self.assertEqual(
                "#!/bin/sh\n"
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH\n"
                "unset PYTHON PYTHONPATH PYTHONHOME PYTHONUSERBASE PYTHONSTARTUP PYTHONWARNINGS\n"
                f'exec /usr/bin/python3 -I -S /usr/lib/loha-port-forwarder/loha/startup.py {module} "$@"\n',
                (self.root / wrapper).read_text(encoding="utf-8"),
            )

    def test_the_control_archive_holds_sorted_md5sums_and_the_maintainer_scripts(self):
        files = sorted(path.relative_to(self.root).as_posix() for path in self.root.rglob("*") if path.is_file())
        self.assertEqual(
            "".join(f"{hashlib.md5((self.root / name).read_bytes()).hexdigest()}  {name}\n" for name in files),
            (self.control / "md5sums").read_text(encoding="utf-8"),
        )
        self.assertEqual(
            {"control", "md5sums", "preinst", "postinst", "prerm", "postrm"},
            {path.name for path in self.control.iterdir()},
        )
        for name in ("preinst", "postinst", "prerm", "postrm"):
            script = self.control / name
            self.assertEqual((REPO_ROOT / "packaging/deb" / name).read_bytes(), script.read_bytes(), name)
            self.assertEqual(0o755, stat.S_IMODE(script.stat().st_mode), name)


class MaintainerScriptTests(unittest.TestCase):
    """Each maintainer script, for each argument dpkg passes, run against stub commands.

    The scripts name their paths literally. A test copy points those paths
    into a temporary directory, so nothing on this host is read or changed,
    and finds the commands only in a directory of stubs that record each call.
    That is what makes running them safe: prerm and postrm call rm -rf on
    fixed system paths, so _run checks that the copy's PATH holds only the
    stubs and that rm is one of them before it runs anything. The caller's
    PATH holds stubs of the same names in another directory: dpkg passes the
    caller's PATH on, so a script that used it would run those, as root.
    """

    SCRIPTS = REPO_ROOT / "packaging" / "deb"
    PROGRAM = "/usr/lib/loha-port-forwarder/loha"
    # The source install's files, as preinst and postrm list them.
    SOURCE_INSTALL = (
        "/etc/systemd/system/loha.service",
        "/usr/local/lib/loha-port-forwarder",
        "/usr/local/bin/loha-install",
        "/usr/local/bin/loha",
        "/usr/local/libexec/loha/loader.sh",
    )
    STUB = """#!/bin/sh
printf '%s\\n' "$0 $*" >> "$STUB_LOG"
case "${0##*/} $1" in
    "systemctl is-active") exit "$STUB_INACTIVE" ;;
    "systemctl is-failed") exit "$STUB_IS_FAILED" ;;
    "systemctl reload") exit "$STUB_RELOAD" ;;
    "systemctl reset-failed") exit "$STUB_RESET_FAILED" ;;
    "python3 -I") [ "$2" = -S ] && exit "$STUB_UNINSTALL" ;;
esac
exit 0
"""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stubs = self.root / "bin"
        self.stubs.mkdir()
        # The caller's PATH: same-named programs a script must never run.
        self.hijack = self.root / "caller-bin"
        self.hijack.mkdir()
        for directory in (self.stubs, self.hijack):
            for name in ("systemctl", "rm", "python3"):
                (directory / name).write_text(self.STUB, encoding="utf-8")
                (directory / name).chmod(0o755)
        self.systemd = self.root / "run-systemd"
        self.systemd.mkdir()

    def _run(self, name, *args, inactive=3, reload_status=0, uninstall_status=0, is_failed_status=1,
             reset_failed_status=0, systemd=True):
        """Run the script; return its exit status, stdout, stderr and the calls, with paths as written."""
        script = (self.SCRIPTS / name).read_text(encoding="utf-8")
        python = "/usr/bin/python3 "
        self.assertEqual({"postinst": 1, "prerm": 1}.get(name, 0), script.count(python), name)
        script = script.replace(python, f"{self.stubs}/python3 ")
        self.assertEqual(name in ("postinst", "postrm"), "/run/systemd/system" in script, name)
        script = script.replace("/run/systemd/system", str(self.systemd if systemd else self.root / "absent"))
        # Each script sets its own PATH to the system directories before any
        # command runs; point that at the stubs.
        system_path = "PATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n"
        head, separator, body = script.partition("set -e\n")
        self.assertEqual(("set -e\n", 1), (separator, script.count(system_path)), name)
        self.assertTrue(re.match(rf"(#[^\n]*\n)*{re.escape(system_path)}", body), name)
        script = script.replace(system_path, f"PATH={self.stubs}\nexport PATH\n")
        self.assertEqual([f"PATH={self.stubs}"], re.findall(r"PATH=\S*", script), name)
        for path in self.SOURCE_INSTALL:
            # Whole paths only: /usr/local/bin/loha is also the start of /usr/local/bin/loha-install.
            script, count = re.subn(rf"(?<=[\s=]){re.escape(path)}(?=\s)", f"{self.root}/host{path}", script)
            self.assertEqual(int(name in ("preinst", "postrm")), count, (name, path))
        copy = self.root / name
        copy.write_text(script, encoding="utf-8")
        log = self.root / "calls"
        log.write_text("", encoding="utf-8")
        environment = {
            "PATH": str(self.hijack), "STUB_LOG": str(log), "STUB_INACTIVE": str(inactive),
            "STUB_RELOAD": str(reload_status), "STUB_UNINSTALL": str(uninstall_status),
            "STUB_IS_FAILED": str(is_failed_status), "STUB_RESET_FAILED": str(reset_failed_status),
        }
        # The safety precondition: every command the copy can find by name is a stub.
        self.assertEqual([f"PATH={self.stubs}"], re.findall(r"PATH=\S*", script))
        self.assertEqual(str(self.hijack), environment["PATH"])
        for directory in (self.stubs, self.hijack):
            self.assertEqual(self.STUB, (directory / "rm").read_text(encoding="utf-8"))
        completed = subprocess.run(
            ["/bin/sh", str(copy), *args], env=environment, capture_output=True, text=True, check=False,
        )
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual([], [call for call in calls if call.startswith(f"{self.hijack}/")], name)
        calls = [call.removeprefix(f"{self.stubs}/") for call in calls]
        return completed.returncode, completed.stdout, completed.stderr, calls

    def test_every_script_is_valid_shell_and_refuses_an_unknown_argument(self):
        for name in ("preinst", "postinst", "prerm", "postrm"):
            with self.subTest(name=name):
                subprocess.run(["/bin/sh", "-n", str(self.SCRIPTS / name)], check=True)
                self.assertTrue((self.SCRIPTS / name).read_text(encoding="utf-8").startswith("#!/bin/sh\n"))
                status, _out, err, calls = self._run(name, "no-such-argument")
                self.assertEqual((1, []), (status, calls))
                self.assertIn("unknown argument 'no-such-argument'", err)

    def test_preinst_lists_the_files_of_a_source_install(self):
        source = Paths()
        self.assertEqual(
            {str(path) for path in (
                source.service_unit, source.package_root, source.installer_wrapper,
                source.cli_wrapper, source.loader_wrapper,
            )},
            set(self.SOURCE_INSTALL),
        )

    def test_preinst_and_postrm_carry_the_same_source_install_check(self):
        # Each script runs on its own, purge included, after the package's
        # files are gone, so neither can read the check from a shared file.
        block = re.compile(r"\nunit=.*?\nsource_install_file\(\) \{\n.*?\n\}\n", re.DOTALL)
        copies = [block.findall((self.SCRIPTS / name).read_text(encoding="utf-8")) for name in ("preinst", "postrm")]
        self.assertEqual(1, len(copies[0]))
        self.assertEqual(copies[0], copies[1])
        for name in ("postinst", "prerm"):
            self.assertNotIn("source_install_file", (self.SCRIPTS / name).read_text(encoding="utf-8"))

    def _plant(self, path, kind):
        planted = Path(f"{self.root}/host{path}")
        planted.parent.mkdir(parents=True, exist_ok=True)
        if kind == "file":
            planted.write_text("", encoding="utf-8")
        else:
            planted.symlink_to("/dev/null" if kind == "mask" else self.root / "missing")
        return planted

    UNIT = "/etc/systemd/system/loha.service"

    def test_preinst_refuses_beside_any_program_file_of_a_source_install(self):
        for action in (("install",), ("upgrade", "0.7.9")):
            with self.subTest(action=action):
                self.assertEqual((0, []), self._run("preinst", *action)[::3])
            for path in (path for path in self.SOURCE_INSTALL if path != self.UNIT):
                for kind in ("file", "dangling link"):
                    # A masked unit beside them does not hide the source install.
                    for unit in ((), ("mask",)):
                        with self.subTest(action=action, path=path, kind=kind, unit=unit):
                            planted = [self._plant(path, kind), *(self._plant(self.UNIT, k) for k in unit)]
                            status, _out, err, calls = self._run("preinst", *action)
                            for each in planted:
                                each.unlink()
                            self.assertEqual((1, []), (status, calls))
                            self.assertIn(f"{self.root}/host{path} exists", err)
                            self.assertIn("sudo loha-install --uninstall", err)
        self.assertEqual((0, []), self._run("preinst", "abort-upgrade", "0.8.0")[::3])

    def test_preinst_refuses_a_unit_that_would_hide_the_package_unit_but_not_a_masked_one(self):
        for action in (("install",), ("upgrade", "0.7.9")):
            for kind in ("file", "dangling link"):
                with self.subTest(action=action, kind=kind):
                    planted = self._plant(self.UNIT, kind)
                    status, _out, err, calls = self._run("preinst", *action)
                    planted.unlink()
                    self.assertEqual((1, []), (status, calls))
                    self.assertIn(f"{self.root}/host{self.UNIT} would hide the unit this package installs", err)
                    self.assertIn("systemctl edit loha.service", err)
                    self.assertNotIn("loha-install", err)
            with self.subTest(action=action, kind="mask"):
                planted = self._plant(self.UNIT, "mask")
                status, _out, err, calls = self._run("preinst", *action)
                planted.unlink()
                self.assertEqual((0, "", []), (status, err, calls))

    COMPILE = f"python3 -I -m compileall -q {PROGRAM}"
    HINT = "LOHA is not running. Run 'sudo loha setup' to configure and start it"

    def test_postinst_configures_without_starting_and_reloads_only_a_running_service(self):
        for previous in ((), ("0.7.9",)):
            with self.subTest(previous=previous, service="not running"):
                status, out, _err, calls = self._run("postinst", "configure", *previous)
                self.assertEqual(0, status)
                self.assertEqual(
                    [self.COMPILE, "systemctl daemon-reload", "systemctl is-active --quiet loha.service"], calls
                )
                self.assertIn(self.HINT, out)
            with self.subTest(previous=previous, service="running"):
                status, out, _err, calls = self._run("postinst", "configure", *previous, inactive=0)
                self.assertEqual(0, status)
                self.assertEqual(
                    [
                        self.COMPILE, "systemctl daemon-reload", "systemctl is-active --quiet loha.service",
                        "systemctl reload loha.service",
                    ],
                    calls,
                )
                self.assertNotIn(self.HINT, out)
        status, out, err, calls = self._run("postinst", "configure", "0.7.9", inactive=0, reload_status=1)
        self.assertEqual(0, status)
        self.assertEqual("systemctl reload loha.service", calls[-1])
        self.assertIn("warning: 'systemctl reload loha.service' failed", err)
        self.assertIn("sudo loha doctor", err)
        status, out, _err, calls = self._run("postinst", "configure", systemd=False)
        self.assertEqual((0, [self.COMPILE]), (status, calls))
        self.assertIn(self.HINT, out)

    def test_postinst_after_an_aborted_operation_only_reloads_the_unit_definitions(self):
        for action in ("abort-upgrade", "abort-remove", "abort-deconfigure"):
            with self.subTest(action=action):
                self.assertEqual((0, ["systemctl daemon-reload"]), self._run("postinst", action, "0.8.0")[::3])
                self.assertEqual((0, []), self._run("postinst", action, "0.8.0", systemd=False)[::3])

    def test_prerm_remove_runs_the_uninstall_and_stops_the_removal_when_it_fails(self):
        uninstall = f"python3 -I -S {self.PROGRAM}/startup.py loha.install --uninstall --non-interactive"
        self.assertEqual(
            (0, [uninstall, f"rm -rf {self.PROGRAM}/__pycache__"]), self._run("prerm", "remove")[::3]
        )
        status, _out, err, calls = self._run("prerm", "remove", uninstall_status=1)
        self.assertEqual((1, [uninstall]), (status, calls))
        self.assertIn("the LOHA uninstall failed, so the package stays installed", err)

    def test_prerm_upgrade_only_drops_the_bytecode(self):
        self.assertEqual((0, [f"rm -rf {self.PROGRAM}/__pycache__"]), self._run("prerm", "upgrade", "0.8.1")[::3])
        for action in ("deconfigure", "failed-upgrade"):
            with self.subTest(action=action):
                self.assertEqual((0, []), self._run("prerm", action, "0.8.1")[::3])

    def test_postrm_remove_forgets_the_unit_and_purge_deletes_only_the_configuration_and_locks(self):
        # A unit that has not failed is not loaded once dpkg has deleted its
        # file, and reset-failed would print an error for it.
        is_failed = "systemctl is-failed --quiet loha.service"
        self.assertEqual((0, ["systemctl daemon-reload", is_failed]), self._run("postrm", "remove")[::3])
        for reset_failed_status in (0, 1):
            with self.subTest(reset_failed_status=reset_failed_status):
                self.assertEqual(
                    (0, ["systemctl daemon-reload", is_failed, "systemctl reset-failed loha.service"]),
                    self._run("postrm", "remove", is_failed_status=0, reset_failed_status=reset_failed_status)[::3],
                )
        self.assertEqual((0, []), self._run("postrm", "remove", systemd=False)[::3])
        self.assertEqual((0, ["rm -rf /etc/loha /etc/.loha-locks"]), self._run("postrm", "purge")[::3])
        planted = self._plant(self.UNIT, "mask")
        self.assertEqual(("", ["rm -rf /etc/loha /etc/.loha-locks"]), self._run("postrm", "purge")[2:])
        planted.unlink()
        for action in ("upgrade", "failed-upgrade", "abort-install", "abort-upgrade", "disappear"):
            with self.subTest(action=action):
                self.assertEqual((0, []), self._run("postrm", action, "0.8.0")[::3])

    def test_postrm_purge_keeps_the_configuration_and_locks_a_source_install_uses(self):
        # After apt remove, a source install may reuse /etc/loha.
        for path in self.SOURCE_INSTALL:
            for kind in ("file", "dangling link"):
                # A masked unit beside a program file does not hide the source install.
                for unit in ((("mask",),) if path != self.UNIT else ()) + ((),):
                    with self.subTest(path=path, kind=kind, unit=unit):
                        planted = [self._plant(path, kind), *(self._plant(self.UNIT, k) for k in unit)]
                        status, _out, err, calls = self._run("postrm", "purge")
                        for each in planted:
                            each.unlink()
                        self.assertEqual((0, []), (status, calls))
                        self.assertIn(
                            "kept /etc/loha and /etc/.loha-locks: LOHA is installed from source "
                            f"({self.root}/host{path} exists)",
                            err,
                        )
                        self.assertIn("sudo loha-install --uninstall --purge", err)

    def test_no_upgrade_step_touches_configuration_data_tuning_drop_in_or_rules(self):
        calls = []
        for name, args in (
            ("prerm", ("upgrade", "0.8.1")),
            ("preinst", ("upgrade", "0.8.0", "0.8.1")),
            ("postrm", ("upgrade", "0.8.1")),
            ("postinst", ("configure", "0.8.0")),
        ):
            for running in (0, 3):
                status, _out, _err, recorded = self._run(name, *args, inactive=running)
                self.assertEqual(0, status, name)
                calls.extend(recorded)
        self.assertTrue(calls)
        for call in calls:
            for protected in ("/etc/loha", ".loha-locks", "sysctl", "modprobe", "loha.service.d", "nft", "--uninstall"):
                self.assertNotIn(protected, call)


if __name__ == "__main__":
    unittest.main()
