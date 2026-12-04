import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from loha.models import PACKAGE_ROOT, Paths
from release_key_cases import IDENTITY, REVOCATION_CASES, install_keys, key_file_cases, key_path_cases

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "release" / "verify" / "get.txt"
VERSION = "1.2.3"
DEB = f"loha-port-forwarder_{VERSION}_all.deb"
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"

# A stand-in for curl that serves WEB/<host>/<path> for https://<host>/<path>, logs each address, and refuses a call
# without the options that keep the download on HTTPS and away from the user's configuration. It also hands the same
# options to the real curl with a plain HTTP address, which must refuse it as a protocol it is not allowed to use
# (exit 1), not as an option it does not know (exit 2), so the options are known to work and not only to be present.
FAKE_CURL = r'''#!/bin/sh
[ "$1" = -q ] || { echo "fake curl: -q is not first" >&2; exit 2; }
case " $* " in *" --proto =https --proto-redir =https "*) ;; *) echo "fake curl: not HTTPS only" >&2; exit 2 ;; esac
out= url= first=yes
for argument; do
  [ -z "$first" ] || { set --; first=; }
  case $argument in https://*) url=$argument; set -- "$@" http://127.0.0.1:9/ ;; *) set -- "$@" "$argument" ;; esac
  [ "$previous" != -o ] || out=$argument
  previous=$argument
done
REAL "$@" 2> /dev/null; [ "$?" -eq 1 ] || { echo "fake curl: the real curl does not refuse HTTP" >&2; exit 2; }
echo "curl $url" >> LOG
[ -f "WEB/${url#https://}" ] || exit 22
cp "WEB/${url#https://}" "$out"
'''
FAKE_ROOT_ID = "#!/bin/sh\necho 0\n"
# The tools the downloader checks for before it downloads anything, each with the Debian package that has it.
TOOLS = {"curl": "curl", "ssh-keygen": "openssh-client", "dpkg-deb": "dpkg", "sha256sum": "coreutils", "cmp": "diffutils"}


def _fill(template, **values):
    for name, value in values.items():
        template = template.replace("{" + name + "}", value, 1)
    return template


class FetcherTests(unittest.TestCase):
    """release/verify/get.txt run as written against a local website and platforms, with no network."""

    @classmethod
    def setUpClass(cls):
        work = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, work)
        cls.text = SCRIPT.read_text(encoding="utf-8")
        cls.platforms = {line.split()[0]: line.split()[1:] for line in
                         re.search(r"\nPLATFORMS='\n(.*?)\n'\n", cls.text, re.DOTALL).group(1).splitlines()}
        # The system's programs without the checked tools, so a test decides whether each exists.
        cls.system = work / "system"
        cls.system.mkdir()
        for directory in SYSTEM_PATH.split(":"):
            for program in os.listdir(directory):
                if program not in TOOLS and not os.path.lexists(cls.system / program):
                    (cls.system / program).symlink_to(Path(directory) / program)
        cls.public, cls.fingerprint, cls.keys = {}, "", {}
        for name in ("release", "other"):
            cls.keys[name] = work / f"{name}-key"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(cls.keys[name])], check=True)
            cls.public[name] = " ".join(cls.keys[name].with_suffix(".pub").read_text(encoding="utf-8").split()[:2])
        cls.fingerprint = subprocess.run(["ssh-keygen", "-E", "sha256", "-lf", str(cls.keys["release"])], check=True,
                                         capture_output=True, text=True).stdout.split()[1]
        cls.signers = f"{IDENTITY} {cls.public['release']}\n"
        cls.debs = {version: cls._deb(work, version) for version in (VERSION, "1.2.2")}
        cls.debs["other-package"] = cls._deb(work, VERSION, package="other-forwarder")

    @staticmethod
    def _deb(work, version, package="loha-port-forwarder"):
        tree = work / f"tree-{package}-{version}"
        (tree / "DEBIAN").mkdir(parents=True)
        (tree / "DEBIAN" / "control").write_text(
            f"Package: {package}\nVersion: {version}\nArchitecture: all\nMaintainer: Test <t@example.invalid>\n"
            "Description: fixture\n", encoding="utf-8")
        # dpkg-deb refuses a control directory with the modes a strict umask leaves.
        for path, mode in ((tree, 0o755), (tree / "DEBIAN", 0o755), (tree / "DEBIAN" / "control", 0o644)):
            path.chmod(mode)
        built = work / f"{package}-{version}.deb"
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(tree), str(built)], check=True,
                       capture_output=True)
        return built.read_bytes()

    def _sign(self, data, key="release", namespace="loha-release-deb"):
        return subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(self.keys[key]), "-n", namespace],
                              input=data, check=True, capture_output=True).stdout

    def _publish(self, root, platform="github", **files):
        """The website and the platform holding a good release of VERSION; files replaces some, None removes one."""
        raw, release = self.platforms.get(platform, self.platforms["github"])
        deb = self.debs[VERSION]
        place = {
            "site latest": "https://site.test/verify/latest.txt",
            "site signers": f"https://site.test/verify/keys/{IDENTITY}.allowed_signers.txt",
            "site fingerprint": f"https://site.test/verify/keys/{IDENTITY}.fingerprint.txt",
            "site revoked": "https://site.test/verify/keys/revoked.txt",
            "site sums": f"https://site.test/verify/v{VERSION}/SHA256SUMS.txt",
            "platform latest": _fill(raw, ref="main", path="release/verify/latest"),
            "platform signers": _fill(raw, ref=f"v{VERSION}", path=f"release/keys/{IDENTITY}.allowed_signers"),
            "platform fingerprint": _fill(raw, ref=f"v{VERSION}", path=f"release/keys/{IDENTITY}.fingerprint"),
            "platform revoked": _fill(raw, ref="main", path="release/keys/revoked"),
            "deb": _fill(release, version=VERSION, file=DEB),
            "sig": _fill(release, version=VERSION, file=f"{DEB}.sig"),
        }
        content = {
            "site latest": f"{VERSION}\n", "platform latest": f"{VERSION}\n",
            "site signers": self.signers, "platform signers": self.signers,
            "site fingerprint": self.fingerprint + "\n", "platform fingerprint": self.fingerprint + "\n",
            "site revoked": "", "platform revoked": "",
            "site sums": f"{hashlib.sha256(deb).hexdigest()}  {DEB}\n{'0' * 64}  loha-port-forwarder-{VERSION}.tar\n",
            "deb": deb, "sig": self._sign(deb),
            **files,
        }
        for name, data in content.items():
            if data is not None:
                path = root / "web" / place[name].removeprefix("https://")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data.encode() if isinstance(data, str) else data)

    def _run(self, root, *arguments, missing=(), as_root=False, extra_platform=None, site="https://site.test/verify",
             owner=None, stand_ins=None):
        """Run the downloader in root/cwd with site as its official website, without the tools named in missing, and
        with the programs stand_ins maps names to the text of; return the result and the addresses it fetched."""
        fakes = root / "fakes"
        shutil.rmtree(fakes, ignore_errors=True)
        fakes.mkdir()
        for tool in TOOLS:
            if tool != "curl" and tool not in missing:
                (fakes / tool).symlink_to(shutil.which(tool, path=SYSTEM_PATH))
        if "curl" not in missing:
            (fakes / "curl").write_text(FAKE_CURL.replace("REAL", shutil.which("curl", path=SYSTEM_PATH) or "false")
                                        .replace("LOG", str(root / "log")).replace("WEB", str(root / "web")),
                                        encoding="utf-8")
        if as_root:
            (fakes / "id").write_text(FAKE_ROOT_ID, encoding="utf-8")
        for name, text in (stand_ins or {}).items():
            (fakes / name).unlink(missing_ok=True)
            (fakes / name).write_text(text, encoding="utf-8")
        for program in fakes.iterdir():
            if not program.is_symlink():
                program.chmod(0o755)
        script = self.text
        replacements = [
            ("SITE=https://loha.zaixian.com/verify\n", f"SITE={site}\n"),
            (f"PATH={SYSTEM_PATH}\n", f"PATH={fakes}:{self.system}\n"),
            (f"keys={Paths.for_host(PACKAGE_ROOT / 'loha').keys_dir}\n", f"keys={root}/package/keys\n"),
            (f"keys={Paths().keys_dir}\n", f"keys={root}/source/keys\n"),
            ("owner=0\n", f"owner={os.getuid() if owner is None else owner}\n"),
            ("/tmp/loha-get.XXXXXX", f"{root}/loha-get.XXXXXX"),
        ]
        if extra_platform:
            replacements.append(("\n'\n", f"\n{extra_platform}\n'\n"))
        for literal, value in replacements:
            self.assertEqual(1, script.count(literal), literal)
            script = script.replace(literal, value)
        (root / "get.txt").write_text(script, encoding="utf-8")
        (root / "log").unlink(missing_ok=True)
        (root / "cwd").mkdir(exist_ok=True)
        result = subprocess.run(["sh", str(root / "get.txt"), *arguments], cwd=root / "cwd", capture_output=True,
                                text=True, timeout=60, env={"PATH": SYSTEM_PATH, "HOME": str(root)})
        self.assertEqual([], list(root.glob("loha-get.*")), "the private work directory must be removed")
        fetched = (root / "log").read_text(encoding="utf-8").splitlines() if (root / "log").exists() else []
        return result, fetched

    def _refused(self, root, error, *arguments, status=1, **options):
        result, fetched = self._run(root, *arguments, **options)
        self.assertEqual(status, result.returncode, result.stderr)
        self.assertIn(error, result.stderr)
        self.assertEqual("", result.stdout)
        self.assertEqual([], list((root / "cwd").iterdir()), "nothing may be kept")
        return fetched

    def _verified(self, root, *arguments, **options):
        result, fetched = self._run(root, *arguments, **options)
        self.assertEqual(0, result.returncode, result.stderr)
        directory = root / "cwd" / f"loha-port-forwarder-{VERSION}"
        self.assertEqual(self.debs[VERSION], (directory / DEB).read_bytes())
        self.assertTrue((directory / f"{DEB}.sig").is_file())
        # apt reads a local package as its unprivileged _apt user where it can, so the files it made are readable.
        self.assertEqual({".": 0o755, DEB: 0o644, f"{DEB}.sig": 0o644},
                         {name: stat.S_IMODE((directory / name).stat().st_mode) for name in (".", DEB, f"{DEB}.sig")})
        self.assertTrue(result.stdout.endswith(f"  sudo apt install ./loha-port-forwarder-{VERSION}/{DEB}\n"
                                               "  sudo loha setup\n"), result.stdout)
        shutil.rmtree(directory)
        return result, fetched

    def test_a_release_both_places_agree_on_is_downloaded_and_verified(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._publish(root)
            result, fetched = self._verified(root, "--platform", "github")
            self.assertIn(f"Verified: loha-port-forwarder-{VERSION}/{DEB}\n", result.stdout)
            self.assertIn(f"Version: {VERSION}, the latest on the official website and on github\n", result.stdout)
            self.assertIn(f"Signed by: {IDENTITY}, {self.fingerprint}\n", result.stdout)
            self.assertIn(f"SHA-256: {hashlib.sha256(self.debs[VERSION]).hexdigest()},", result.stdout)
            self.assertTrue(all(line.startswith("curl https://") for line in fetched), fetched)
            # A named version needs no latest file, and --dir puts the files where it says.
            for path in (root / "web").rglob("latest*"):
                path.unlink()
            # dash's echo would turn the backslash in this name into a control character.
            directory = root / "my dir\\t"
            result, _ = self._run(root, "--platform", "github", "--version", VERSION, "--dir", str(directory))
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn(f"Verified: {directory}/{DEB}\n", result.stdout)
            self.assertIn(f"Version: {VERSION}, as requested\n", result.stdout)
            self.assertIn(f"  sudo apt install '{directory}/{DEB}'\n", result.stdout)
            self.assertEqual(self.debs[VERSION], (directory / DEB).read_bytes())
            self.assertEqual(0o755, stat.S_IMODE(directory.stat().st_mode))
            # A directory the user named and that exists keeps its mode.
            existing = root / "existing"
            existing.mkdir(mode=0o700)
            existing.chmod(0o700)
            result, _ = self._run(root, "--platform", "github", "--version", VERSION, "--dir", str(existing))
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(0o700, stat.S_IMODE(existing.stat().st_mode))
            self.assertEqual(0o644, stat.S_IMODE((existing / DEB).stat().st_mode))

    def test_anything_the_two_places_disagree_on_or_the_release_fails_is_refused(self):
        other_deb, renamed = self.debs["1.2.2"], self.debs["other-package"]
        cases = {
            # (files to replace, arguments beyond --platform github, expected error)
            # Both are versions, as in the minutes between publishing on the platform and on the website; it is
            # still refused, since one place holding a version back looks the same.
            "the latest versions differ": (
                {"platform latest": "1.2.2\n"}, (),
                f"the latest version is {VERSION} on the official website and 1.2.2 on github; a new release may be "
                "being published: retry in about 10 minutes, or name a version with --version"),
            "a latest file that is no version on one side": (
                {"site latest": "garbage\n"}, (), "the latest version differs between the official website and github"),
            "the same version in other bytes": (
                {"platform latest": f"{VERSION}\n\n"}, (), "the latest version differs between the official website"),
            "the release keys differ": (
                {"site signers": f"{IDENTITY} {self.public['other']}\n"}, (), f"the release key {IDENTITY} differs"),
            "the fingerprints differ": (
                {"platform fingerprint": "SHA256:" + "A" * 43 + "\n"}, (), "fingerprint of the release key"),
            "a digest the website does not list": (
                {"site sums": f"{'0' * 64}  {DEB}\n"}, (), "is not the one the official website lists"),
            "no digest on the website": ({"site sums": ""}, (), f"the SHA256SUMS.txt of the official website does not list {DEB}"),
            "a SHA256SUMS line that is no digest": (
                {"site sums": f"{'z' * 64}  {DEB}\n"}, (), "is not one SHA-256 digest"),
            "SHA256SUMS listing the package twice": (
                {"site sums": f"{'0' * 64}  {DEB}\n" * 2}, (), "is not one SHA-256 digest"),
            "a signature by another key": (
                {"sig": self._sign(self.debs[VERSION], key="other")}, (), "package signature verification failed"),
            "a signature in the tag namespace": (
                {"sig": self._sign(self.debs[VERSION], namespace="git")}, (), "package signature verification failed"),
            "a changed package": ({"deb": self.debs[VERSION][:-1] + b"\0"}, (), "package signature verification failed"),
            "a signed package of another version under this name": (
                {"deb": other_deb, "sig": self._sign(other_deb)}, (), f"the package is not loha-port-forwarder {VERSION}"),
            "a signed package of this version under another package name": (
                {"deb": renamed, "sig": self._sign(renamed)}, (), f"the package is not loha-port-forwarder {VERSION}"),
            "a missing file": ({"sig": None}, (), "cannot download"),
            "a file over the size limit": ({"site latest": "x" * (1024 * 1024 + 1)}, (), "is larger than"),
            "a latest file that is no version": (
                {"site latest": "../1.2.3\n", "platform latest": "../1.2.3\n"}, (), "not a version: ../1.2.3"),
            "a named version that is no version": ({}, ("--version", "1.2"), "not a version: 1.2"),
            "an --accept-key that is not the key": ({}, ("--accept-key", "SHA256:" + "A" * 43), "is not the fingerprint"),
        }
        for case, (files, arguments, error) in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self._publish(root, **files)
                self._refused(root, error, "--platform", "github", *arguments)

    def test_every_revocation_list_is_read_and_any_listing_refuses(self):
        for place in ("site revoked", "platform revoked", "installed"):
            for case, (text, revoked) in REVOCATION_CASES.items():
                with self.subTest(place=place, case=case), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    self._publish(root, **({} if place == "installed" else {place: text}))
                    if place == "installed":
                        install_keys(root / "package" / "keys", self.signers, self.fingerprint, text)
                    if revoked:
                        self._refused(root, f"the release key {IDENTITY} has been revoked", "--platform", "github")
                    else:
                        self._verified(root, "--platform", "github")

    def test_installed_keys_come_first_and_a_new_key_needs_accept_key(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            # The installed keys are used without fetching any: here both places offer another key.
            other = {"site signers": f"{IDENTITY} {self.public['other']}\n",
                     "platform signers": f"{IDENTITY} {self.public['other']}\n"}
            self._publish(root, **other)
            install_keys(root / "source" / "keys", self.signers, self.fingerprint, "")
            _, fetched = self._verified(root, "--platform", "github")
            self.assertFalse([line for line in fetched if "allowed_signers" in line], fetched)
            # Installed keys without this identity: the two places' key is shown but not used until accepted.
            self._publish(root)
            for name in (f"{IDENTITY}.allowed_signers", f"{IDENTITY}.fingerprint"):
                (root / "source" / "keys" / name).unlink()
            fetched = self._refused(root, f"rerun with --accept-key {self.fingerprint}", "--platform", "github")
            self.assertFalse([line for line in fetched if DEB in line], fetched)
            self._refused(root, f"rerun with --accept-key {self.fingerprint}", "--platform", "github",
                          "--accept-key", "SHA256:" + "A" * 43)
            self._verified(root, "--platform", "github", "--accept-key", self.fingerprint)

    def test_installed_keys_are_trusted_only_on_a_path_root_alone_controls(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._publish(root)
            reset, cases = key_path_cases(root, self.signers, self.fingerprint)
            for case, (change, owner, error) in cases.items():
                with self.subTest(case=case):
                    reset()
                    if change is not None:
                        change()
                    if error is None:
                        self._verified(root, "--platform", "github", owner=owner)
                    else:
                        self._refused(root, error, "--platform", "github", owner=owner)

    def test_key_files_are_checked_as_the_tag_verifier_checks_them(self):
        for source in ("installed", "the two places"):
            for case, (signers, digest, error) in key_file_cases(self.public, self.fingerprint).items():
                with self.subTest(source=source, case=case), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    if source == "installed":
                        self._publish(root)
                        install_keys(root / "package" / "keys", signers, digest, "")
                    else:
                        self._publish(root, **{f"{place} {name}": text for place in ("site", "platform")
                                               for name, text in (("signers", signers), ("fingerprint", digest + "\n"))})
                    self._refused(root, error, "--platform", "github")

    def test_the_platform_is_required_and_comes_from_the_list(self):
        mirror = "mirror https://raw.mirror.test/{ref}/{path} https://dl.mirror.test/v{version}/{file}"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.assertEqual([], self._refused(root, "platforms: github", status=2))
            self._refused(root, "unknown platform: codeberg", "--platform", "codeberg", status=2)
            self._refused(root, "unknown platform: git.b", "--platform", "git.b", status=2)
            self._refused(root, "unknown argument: --yes", "--platform", "github", "--yes", status=2)
            for option in ("--platform", "--version", "--dir", "--accept-key"):
                arguments = ("--platform", "github", option, "") if option != "--platform" else (option, "")
                self.assertEqual([], self._refused(root, f"{option} needs a value", *arguments, status=2), option)
            self._refused(root, "platforms: github mirror", "--platform", "gitlab", status=2, extra_platform=mirror)
            self.platforms["mirror"] = mirror.split()[1:]
            self.addCleanup(self.platforms.pop, "mirror")
            self._publish(root, platform="mirror")
            _, fetched = self._verified(root, "--platform", "mirror", extra_platform=mirror)
            self.assertIn(f"curl https://dl.mirror.test/v{VERSION}/{DEB}", fetched)
            self.assertFalse([line for line in fetched if "github" in line], fetched)

    def test_a_failing_tool_is_refused_and_never_taken_for_an_empty_result(self):
        grep = shutil.which("grep", path=SYSTEM_PATH)
        cases = {
            # sha256sum fails while the website lists no digest for the package: an empty digest must not pass.
            "sha256sum fails": ({"sha256sum": "#!/bin/sh\nexit 1\n"}, {"site sums": ""}, f"cannot compute the SHA-256 of {DEB}"),
            "sha256sum prints no digest": (
                {"sha256sum": "#!/bin/sh\necho 'not a digest  -'\n"}, {"site sums": ""}, "sha256sum printed no SHA-256 digest"),
            "awk cannot read SHA256SUMS": (
                {"awk": "#!/bin/sh\nexit 2\n"}, {"site sums": ""}, "cannot read the SHA256SUMS.txt of the official website"),
            # grep that cannot read a revocation list exits 2, which must not pass as the identity not being there.
            "grep cannot read a revocation list": (
                {"grep": f'#!/bin/sh\ncase " $* " in *"{IDENTITY}[[:space:]]"*) exit 2 ;; esac\nexec {grep} "$@"\n'}, {},
                "cannot read"),
        }
        for case, (stand_ins, files, error) in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self._publish(root, **files)
                self._refused(root, error, "--platform", "github", stand_ins=stand_ins)

    def test_a_missing_tool_stops_it_with_the_install_hint_before_any_download(self):
        for tool, package in TOOLS.items():
            with self.subTest(tool=tool), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self._publish(root)
                fetched = self._refused(root, f"{tool} is not installed; install it with: sudo apt install {package}",
                                        "--platform", "github", missing=(tool,))
                self.assertEqual([], fetched)

    def test_it_refuses_root_an_unnamed_website_and_an_existing_directory_before_downloading(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._publish(root)
            self.assertEqual([], self._refused(root, "not as root", "--platform", "github", as_root=True))
            self.assertEqual([], self._refused(root, "does not name the official website", "--platform", "github",
                                               site="http://site.test/verify"))
            (root / "cwd" / f"loha-port-forwarder-{VERSION}").mkdir(parents=True)
            result, fetched = self._run(root, "--platform", "github", "--version", VERSION)
            self.assertEqual(1, result.returncode)
            self.assertIn("already exists", result.stderr)
            self.assertEqual([], fetched)

    def test_a_download_cut_short_runs_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._publish(root)
            full = self._run(root, "--platform", "github")[0].stdout
            self.assertIn("sudo apt install", full)
            shutil.rmtree(root / "cwd")
            (root / "log").unlink()
            script = (root / "get.txt").read_text(encoding="utf-8")
            lines = script.splitlines(keepends=True)
            cuts = [len("".join(lines[:count])) for count in range(len(lines))]
            cuts += range(len(script) - len(lines[-1]), len(script) - 1)
            for cut in cuts:
                (root / "cut.txt").write_text(script[:cut], encoding="utf-8")
                result = subprocess.run(["sh", str(root / "cut.txt"), "--platform", "github"], cwd=root,
                                        capture_output=True, text=True, timeout=60)
                self.assertFalse((root / "log").exists(), cut)
                self.assertNotIn("sudo", result.stdout, cut)
                self.assertFalse((root / f"loha-port-forwarder-{VERSION}").exists(), cut)


if __name__ == "__main__":
    unittest.main()
