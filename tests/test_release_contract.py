import re
import os
import shlex
import hashlib
import itertools
import shutil
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path

from loha.models import PACKAGE_ROOT, Paths
from release_key_cases import REVOCATION_CASES, install_keys, key_file_cases, key_path_cases


class ReleaseInstallContractTests(unittest.TestCase):
    def setUp(self):
        self.repo_root = Path(__file__).resolve().parents[1]

    def _manual_block(self, relative, pattern):
        text = (self.repo_root / relative).read_text(encoding="utf-8")
        match = re.search(pattern, text, re.DOTALL)
        self.assertIsNotNone(match, relative)
        return match.group(1)

    @staticmethod
    def _git(repo, *args, env):
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env
        ).stdout.strip()

    def _signed_tag_fixture(self, root):
        """A one-commit repository, two throwaway signing keys, and trust inputs naming only the first.

        The repository's main branch, also as origin/main, holds only an empty release/keys/revoked: it stands for
        the platform's default branch, whose revocation list the block reads.
        """
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(root),
            "TMPDIR": str(root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Release Test",
            "GIT_AUTHOR_EMAIL": "release@example.invalid",
            "GIT_COMMITTER_NAME": "Release Test",
            "GIT_COMMITTER_EMAIL": "release@example.invalid",
        }
        keys = {}
        for name in ("release", "other"):
            keys[name] = root / f"{name}-key"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(keys[name])], check=True, env=env)
        public = {name: " ".join(key.with_suffix(".pub").read_text(encoding="utf-8").split()[:2]) for name, key in keys.items()}
        signers = root / "loha-release-allowed-signers"
        signers.write_text(f"loha-release-2026 {public['release']}\n", encoding="utf-8")
        fingerprint = subprocess.run(
            ["ssh-keygen", "-lf", str(keys["release"])], check=True, capture_output=True, text=True, env=env
        ).stdout.split()[1]
        repo = root / "repo"
        (repo / "src" / "loha").mkdir(parents=True)
        (repo / "src" / "loha" / "startup.py").write_text("# fixture\n", encoding="utf-8")
        (repo / "README.md").write_text("# fixture\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", "-b", "fixture", str(repo)], check=True, env=env)
        self._git(repo, "add", ".", env=env)
        self._git(repo, "commit", "-qm", "fixture", env=env)
        self._platform_revoked(repo, env, b"")

        def sign_tag(name, key, target="HEAD"):
            self._git(repo, "-c", "gpg.format=ssh", "-c", f"user.signingkey={keys[key]}",
                      "tag", "-s", "-m", f"LOHA {name}", name, target, env=env)

        return env, repo, public, signers, fingerprint, sign_tag

    def _platform_revoked(self, repo, env, text):
        """Point main and origin/main of repo at a commit whose release/keys/revoked holds text."""
        commit = self._commit(repo, env, {"release/keys/revoked": text})
        for ref in ("refs/heads/main", "refs/remotes/origin/main"):
            self._git(repo, "update-ref", ref, commit, env=env)

    def _tag_builder(self, root, repo, env):
        """Build tag objects by hand; each signature covers everything before its own block, as git's do."""

        def ssh(key, namespace="git"):
            return lambda data: subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(root / f"{key}-key"), "-n", namespace],
                                               input=data, check=True, capture_output=True, env=env).stdout

        def tag(name, message, *signers, target=None, header=None, ref=True):
            target = target or self._git(repo, "rev-parse", "HEAD", env=env)
            header = header or f"object {target}\ntype commit\ntag {name}\n"
            data = (header + "tagger Release Test <release@example.invalid> 0 +0000\n\n").encode() + message
            for sign in signers:
                data += sign(data)
            object_id = subprocess.run(["git", "-C", str(repo), "hash-object", "-t", "tag", "-w", "--stdin", "--literally"],
                                       input=data, check=True, capture_output=True, env=env).stdout.decode().strip()
            if ref:
                # update-ref parses tag objects and refuses malformed ones, so write the loose ref itself.
                (repo / ".git" / "refs" / "tags" / name).write_text(object_id + "\n", encoding="ascii")
            return object_id

        return ssh, tag

    def _commit(self, repo, env, files):
        """A parentless commit holding exactly these files, built without touching the work tree."""
        index = repo / ".git" / "fixture-index"
        index_env = {**env, "GIT_INDEX_FILE": str(index)}
        for path, content in files.items():
            blob = subprocess.run(["git", "-C", str(repo), "hash-object", "-w", "--stdin"], input=content,
                                  check=True, capture_output=True, env=env).stdout.decode().strip()
            self._git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}", env=index_env)
        tree = self._git(repo, "write-tree", env=index_env)
        index.unlink()
        return self._git(repo, "commit-tree", "-m", "fixture", tree, env=env)

    def _crafted_tags(self, root, repo, env):
        commit = self._git(repo, "rev-parse", "HEAD", env=env)
        evil = self._commit(repo, env, {"src/loha/startup.py": b"EVIL\n"})
        ssh, tag = self._tag_builder(root, repo, env)

        def openpgp(data):
            return subprocess.run(["gpg", "--batch", "--armor", "--detach-sign", "-u", "other@example.invalid"],
                                  input=data, check=True, capture_output=True, env=env).stdout

        tag("v0.1.1", b"LOHA v0.1.1\n", ssh("release"))
        # Text tools may stop reading at a NUL byte, while git takes the last signature block in the object.
        padding = b"x" * 99 + b"\n"
        tag("v0.1.2", b"LOHA v0.1.2\n-----BEGIN SSH SIGNATURE-----\n" + padding * 3000 + b"\0\n", openpgp)
        tag("v0.1.3", b"LOHA v0.1.3\n", ssh("release"), ssh("other"))
        tag("v0.1.4", b"LOHA v0.1.4\n", ssh("release"), openpgp)
        tag("v0.1.5", b"LOHA v0.1.5\n", ssh("release"), lambda data: b"trailing\n")
        tag("v0.1.6", "LOHA v0.1.6 \u00e9\n".encode(), ssh("release"))
        tag("v0.1.7", b"LOHA v0.1.7\0\n", ssh("release"))
        tag("v0.1.8", b"LOHA v0.1.8\n", lambda data: ssh("release")(data).rsplit(b"-----END", 1)[0])
        tag("v0.1.9", b"LOHA v0.1.9\r\n", ssh("release"))
        tag("v0.2.0", b"LOHA v0.2.0\n", ssh("release", namespace="file"))
        # ssh-keygen skips whitespace inside the armour, so only the block check refuses this valid signature.
        tag("v0.2.9", b"LOHA v0.2.9\n", lambda data: ssh("release")(data).replace(b"\n", b" \n", 2).replace(b"----- \n", b"-----\n", 1))
        # The release signature of v0.2.1, moved onto a header that names another commit.
        good = subprocess.run(["git", "-C", str(repo), "cat-file", "tag", tag("v0.2.1", b"LOHA v0.2.1\n", ssh("release"), ref=False)],
                              check=True, capture_output=True, env=env).stdout
        tag("v0.2.1", b"LOHA v0.2.1\n", lambda data: good[good.index(b"-----BEGIN SSH SIGNATURE-----"):], target=evil)
        # Headers git would read differently from what they appear to say; all carry a valid release signature.
        tree = self._git(repo, "rev-parse", "HEAD^{tree}", env=env)
        for name, header in (
            ("v0.2.2", f"object {commit}\ntype tree\ntag v0.2.2\n"),
            ("v0.2.3", f"object {commit[:12]}\ntype commit\ntag v0.2.3\n"),
            ("v0.2.4", f"object {commit}\nobject {evil}\ntype commit\ntag v0.2.4\n"),
            ("v0.2.5", "type commit\ntag v0.2.5\n"),
            ("v0.2.6", f"tag v0.2.6\ntype commit\nobject {commit}\n"),
            ("v0.2.7", f"object {tree}\ntype commit\ntag v0.2.7\n"),
            ("v0.2.8", f"object {commit}\ntype commit\nextra field\ntag v0.2.8\n"),
        ):
            tag(name, f"LOHA {name}\nobject {commit}\n".encode(), ssh("release"), header=header)

    MANUALS = ("MANUAL.md", "MANUAL_zh_CN.md")
    TAG_BLOCK = "release/verify/verify-tag.txt"
    WORK_TEMPLATE = "/tmp/loha-verify.XXXXXX"
    # Where the package and a source install put the release keys, in the order the block tries them.
    PACKAGE_KEYS = Paths.for_host(PACKAGE_ROOT / "loha").keys_dir
    SOURCE_KEYS = Paths().keys_dir

    def _filled_tag_block(self, root, repo, signers, fingerprint, *, tag=None, archive=None, revoked=None,
                          owner=os.getuid(), sums=None):
        """The tag verification block with its placeholders set and its work directory under root.

        Without tag or archive, the block keeps its own LOHA_VERSION and its own archive directory. Without revoked,
        the revocation list is an empty file. Without sums, SHA256SUMS is a file listing the digest of the archive
        of the commit the tag points to, or an empty file when there is no such tag. The installed key directories
        it looks in are root/package/keys and root/source/keys, so the host's own keys are never read, and owner may
        own them as well as root, so a test need not run as root; owner 0 keeps the block as written.
        """
        text = (self.repo_root / self.TAG_BLOCK).read_text(encoding="utf-8")
        version = re.search(r"LOHA_VERSION=([^\n]+)", text).group(1)
        if revoked is None:
            revoked = root / "no-revocations"
            revoked.touch()
        if sums is None:
            sums = self._sums(root, repo, tag or f"v{version}")
        replacements = [
            ("SOURCE_REPO=/absolute/path/to/loha-port-forwarder", f"SOURCE_REPO={shlex.quote(str(repo))}"),
            ("ALLOWED_SIGNERS=\n", f"ALLOWED_SIGNERS={shlex.quote(str(signers))}\n"),
            ("FINGERPRINT=\n", f"FINGERPRINT={shlex.quote(fingerprint)}\n"),
            ("REVOKED=\n", f"REVOKED={shlex.quote(str(revoked))}\n"),
            ("SHA256SUMS=\n", f"SHA256SUMS={shlex.quote(str(sums))}\n"),
            (f"keys={self.PACKAGE_KEYS}\n", f"keys={root}/package/keys\n"),
            (f"keys={self.SOURCE_KEYS}\n", f"keys={root}/source/keys\n"),
            ("owner=0\n", f"owner={owner}\n"),
            (self.WORK_TEMPLATE, f"{root}/loha-verify.XXXXXX"),
        ]
        if tag is not None:
            replacements.append((f"LOHA_VERSION={version}\n", f"LOHA_VERSION={shlex.quote(tag.removeprefix('v'))}\n"))
        if archive is not None:
            replacements.append(('ARCHIVE_PATH="$ARCHIVE_DIR/loha-port-forwarder-$LOHA_VERSION.tar"',
                                 f"ARCHIVE_PATH={shlex.quote(str(archive))}"))
        for literal, value in replacements:
            self.assertEqual(1, text.count(literal), literal)
            text = text.replace(literal, value)
        return text

    def _sums(self, root, repo, tag):
        """A SHA256SUMS file as the official website publishes it, for the archive of the commit tag points to."""
        clean = {"PATH": "/usr/bin:/bin", "HOME": str(root / "empty-home"), "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_NO_REPLACE_OBJECTS": "1"}
        archive = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", f"refs/tags/{tag}^{{commit}}"],
                                 capture_output=True, env=clean)
        path = root / f"sums-{next(self._serial)}"
        name = f"loha-port-forwarder-{tag.removeprefix('v')}.tar"
        listing = f"{'0' * 64}  {name}.gz\n{hashlib.sha256(archive.stdout).hexdigest()}  {name}\n"
        path.write_text(listing if archive.returncode == 0 else "", encoding="utf-8")
        return path

    _serial = itertools.count()

    def _tag_verifier(self, root, repo):
        """The tag verification block as verify(tag, signers, fingerprint, archive, env, cwd, revoked=None, owner=uid,
        sums=None).

        It prints the archive's digest on stdout only when every check passed. The block runs as written, with its
        variables set to the arguments and its private work directory created under root instead of /tmp.
        """

        def verify(tag, signers, fingerprint, archive, env, cwd, revoked=None, owner=os.getuid(), sums=None):
            text = self._filled_tag_block(root, repo, signers, fingerprint, tag=tag, archive=archive, revoked=revoked,
                                          owner=owner, sums=sums)
            return self._run_bounded(["bash", "-eu", "-c", text + 'printf "%s\\n" "$EXPECTED_SHA256"\n'], env, 60,
                                     f"the block blocked on {tag}", cwd=cwd)

        return verify

    def _run_bounded(self, argv, env, timeout, blocked, cwd=None):
        """Run argv in its own session; a run that blocks, as on reading a FIFO, fails the test with the message
        blocked instead of hanging it, and leaves no process of the session behind."""
        process = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                                   start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            self.fail(blocked)
        return subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)

    def _rejection_cases(self, root, env, public, fingerprint):
        """Each case as (tag, run options, expected error), with the files and programs it needs created under root."""

        def signers_file(name, text):
            path = root / name
            path.write_text(text, encoding="utf-8")
            return path

        with_options = signers_file("with-options", f"loha-release-2026 namespaces=\"git\" {public['other']}\n")
        fake_root = root / "fake-root"
        fake_root.mkdir()
        (fake_root / "id").write_text("#!/bin/sh\necho 0\n", encoding="utf-8")
        (fake_root / "id").chmod(0o755)
        # git that writes part of the archive and then fails, as on a full disk.
        failing_archive = root / "failing-archive"
        failing_archive.mkdir()
        (failing_archive / "git").write_text(
            '#!/bin/sh\nif [ "$1" = -C ] && [ "$3" = archive ]; then printf partial; exit 1; fi\n'
            'exec /usr/bin/git "$@"\n', encoding="utf-8")
        (failing_archive / "git").chmod(0o755)

        def stand_in(name, text):
            """A directory holding only an executable called name, for the front of PATH."""
            directory = root / f"stand-in-{len(list(root.glob('stand-in-*')))}"
            directory.mkdir()
            (directory / name).write_text(text, encoding="utf-8")
            (directory / name).chmod(0o755)
            return f"{directory}:{env['PATH']}"

        # grep that cannot read its file, exit status 2, when its arguments hold the text given; and tr that fails
        # when its first argument is the one given. Neither may pass as finding nothing.
        grep_error = {text: stand_in("grep", f'#!/bin/sh\ncase " $* " in *"{text}"*) exit 2 ;; esac\n'
                                             f'exec {shutil.which("grep", path=env["PATH"])} "$@"\n')
                      for text in ("loha-release-2026[[:space:]]", " -v ", "gitattributes")}
        tr_error = {first: stand_in("tr", f'#!/bin/sh\n[ "$1" != \'{first}\' ] || exit 1\n'
                                          f'exec {shutil.which("tr", path=env["PATH"])} "$@"\n')
                    for first in ("-d", "\\000")}
        failing_sha256sum = stand_in("sha256sum", "#!/bin/sh\nexit 1\n")
        garbage_sha256sum = stand_in("sha256sum", "#!/bin/sh\necho 'not a digest  -'\n")
        failing_awk = stand_in("awk", "#!/bin/sh\nexit 2\n")
        other_sums = signers_file("other-sums", f"{'0' * 64}  loha-port-forwarder-0.0.1.tar\n")
        unlisted_sums = signers_file("unlisted-sums", f"{'0' * 64}  loha-port-forwarder-0.0.2.tar\n")
        malformed_sums = signers_file("malformed-sums", f"{'z' * 64}  loha-port-forwarder-0.0.1.tar\n")
        twice_sums = signers_file("twice-sums", f"{'0' * 64}  loha-port-forwarder-0.0.1.tar\n" * 2)
        unreadable = signers_file("unreadable-fingerprint", fingerprint + "\n")
        unreadable.chmod(0)
        # Nothing writes to the FIFO, so reading it would block; /dev/null reads as an empty file.
        fifo = root / "fifo"
        os.mkfifo(fifo)
        special = {"a FIFO": fifo, "a device": Path("/dev/null")}

        cases = {
            "signed by a key outside allowed_signers": ("v0.0.2", {}, "tag signature verification failed"),
            "signed with OpenPGP by a key in the user's keyring": ("v0.0.6", {}, "exactly one SSH signature"),
            "OpenPGP signature hidden after a NUL byte and a decoy SSH line": ("v0.1.2", {}, "not plain ASCII text"),
            "two SSH signature blocks": ("v0.1.3", {}, "exactly one SSH signature block"),
            "SSH signature block followed by an OpenPGP one": ("v0.1.4", {}, "exactly one SSH signature block"),
            "text after the SSH signature block": ("v0.1.5", {}, "exactly one SSH signature block"),
            "release-signed tag with a non-ASCII byte": ("v0.1.6", {}, "not plain ASCII text"),
            "release-signed tag with a NUL byte": ("v0.1.7", {}, "not plain ASCII text"),
            "SSH signature block without its END line": ("v0.1.8", {}, "exactly one SSH signature block"),
            "release-signed tag with a CR byte": ("v0.1.9", {}, "not plain ASCII text"),
            "release signature in another namespace": ("v0.2.0", {}, "tag signature verification failed"),
            "space inside the SSH signature block": ("v0.2.9", {}, "exactly one SSH signature block"),
            "release signature moved onto a header for another commit": ("v0.2.1", {}, "tag signature verification failed"),
            "header says type tree": ("v0.2.2", {}, "header is not"),
            "header with a short object ID": ("v0.2.3", {}, "header is not"),
            "header with a second object line": ("v0.2.4", {}, "header is not"),
            "header without an object line": ("v0.2.5", {}, "header is not"),
            "header in another order": ("v0.2.6", {}, "header is not"),
            "header names a tree as a commit": ("v0.2.7", {}, "does not point to a commit"),
            "tag line not on line 3": ("v0.2.8", {}, "names a different version"),
            # An empty value means the installed keys, not an empty key; the key files themselves are checked
            # in test_tag_verifier_checks_the_key_files_as_the_downloader_does.
            "empty fingerprint": ("v0.0.1", {"fingerprint": ""}, "no LOHA release keys are installed"),
            "options line and an empty fingerprint": (
                "v0.0.2", {"signers": with_options, "fingerprint": ""}, "no LOHA release keys are installed"),
            "fingerprint mismatch given": ("v0.0.1", {"fingerprint": "SHA256:" + "A" * 43}, "fingerprint mismatch"),
            "allowed_signers missing": ("v0.0.1", {"signers": root / "missing-signers"}, "cannot read"),
            "tag does not exist": ("v9.9.9", {}, "v9.9.9 is not an annotated tag"),
            "lightweight tag": ("v0.0.3", {}, "not an annotated tag"),
            "unsigned annotated tag": ("v0.0.4", {}, "exactly one SSH signature"),
            "signed tag for another version under the pinned name": ("v0.0.5", {}, "names a different version"),
            "running as root": ("v0.0.1", {"path": f"{fake_root}:{env['PATH']}"}, "not as root"),
            "archive write fails": ("v0.0.1", {"path": f"{failing_archive}:{env['PATH']}"}, "could not be written"),
            "REVOKED left empty": ("v0.0.1", {"revoked": ""}, "set REVOKED to the current revoked.txt of the official website"),
            "SHA256SUMS left empty": ("v0.0.1", {"sums": ""}, "set SHA256SUMS to the SHA256SUMS.txt of the official website"),
            "SHA256SUMS missing": ("v0.0.1", {"sums": root / "missing-sums"}, "cannot read SHA256SUMS"),
            "SHA256SUMS a directory": ("v0.0.1", {"sums": root}, "cannot read SHA256SUMS"),
            "SHA256SUMS with another digest": ("v0.0.1", {"sums": other_sums}, "not the one the official website lists"),
            "SHA256SUMS without this version": (
                "v0.0.1", {"sums": unlisted_sums}, "does not list loha-port-forwarder-0.0.1.tar"),
            # With no pipeline to hide it, the failure stops the block before an empty digest can meet an empty line.
            "sha256sum fails and SHA256SUMS lacks this version": (
                "v0.0.1", {"sums": unlisted_sums, "path": failing_sha256sum}, "cannot compute the SHA-256"),
            "sha256sum prints no digest and SHA256SUMS lacks this version": (
                "v0.0.1", {"sums": unlisted_sums, "path": garbage_sha256sum}, "sha256sum printed no SHA-256 digest"),
            "awk cannot read SHA256SUMS": ("v0.0.1", {"sums": unlisted_sums, "path": failing_awk}, "cannot read SHA256SUMS"),
            "a SHA256SUMS line that is no digest": ("v0.0.1", {"sums": malformed_sums}, "is not one SHA-256 digest"),
            "SHA256SUMS listing the archive twice": ("v0.0.1", {"sums": twice_sums}, "is not one SHA-256 digest"),
            "grep cannot read the revocation list": (
                "v0.0.1", {"path": grep_error["loha-release-2026[[:space:]]"]}, "cannot read"),
            "grep cannot read the signature block": ("v0.0.1", {"path": grep_error[" -v "]}, "cannot read"),
            "grep cannot read the file list": ("v0.0.1", {"path": grep_error["gitattributes"]}, "cannot read"),
            "tr cannot read the tag object": ("v0.0.1", {"path": tr_error["-d"]}, "cannot read the tag object"),
            "tr cannot read the file list": ("v0.0.1", {"path": tr_error["\\000"]}, "cannot read the file list"),
            "FINGERPRINT a directory": ("v0.0.1", {"fingerprint": str(root)}, "cannot read the fingerprint file"),
            "FINGERPRINT a path that does not exist": (
                "v0.0.1", {"fingerprint": str(root / "missing-fingerprint")}, "not a SHA256 key fingerprint"),
            "FINGERPRINT an unreadable file": ("v0.0.1", {"fingerprint": str(unreadable)}, "cannot read the fingerprint file"),
        }
        for kind, path in special.items():
            cases[f"FINGERPRINT {kind}"] = ("v0.0.1", {"fingerprint": str(path)}, f"cannot read the fingerprint file {path}")
            cases[f"ALLOWED_SIGNERS {kind}"] = ("v0.0.1", {"signers": path}, f"cannot read the allowed_signers file {path}")
            cases[f"REVOKED {kind}"] = ("v0.0.1", {"revoked": path}, f"cannot read the revocation list {path}")
            cases[f"SHA256SUMS {kind}"] = ("v0.0.1", {"sums": path}, f"cannot read SHA256SUMS {path}")
        if os.geteuid() == 0:
            del cases["FINGERPRINT an unreadable file"]  # root reads it anyway.
        return cases

    def _rejection_fixture(self, root):
        """Signed, unsigned, foreign and crafted tags, then a later commit, and the cases that must refuse them."""
        env, repo, public, signers, fingerprint, sign_tag = self._signed_tag_fixture(root)
        sign_tag("v0.0.1", "release")
        sign_tag("v0.0.2", "other")
        self._git(repo, "tag", "v0.0.3", env=env)
        self._git(repo, "tag", "-a", "-m", "unsigned", "v0.0.4", env=env)
        self._git(repo, "update-ref", "refs/tags/v0.0.5", self._git(repo, "rev-parse", "refs/tags/v0.0.1", env=env), env=env)
        # An OpenPGP key the user's keyring holds: git would verify such a tag with gpg, not allowed_signers.
        gnupg = root / "gnupg"
        gnupg.mkdir(mode=0o700)
        env["GNUPGHOME"] = str(gnupg)
        self.addCleanup(subprocess.run, ["gpgconf", "--kill", "all"], env=dict(env), capture_output=True)
        subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-gen-key", "Other <other@example.invalid>",
                        "ed25519", "sign", "never"], check=True, capture_output=True, env=env)
        self._git(repo, "-c", "gpg.format=openpgp", "-c", "user.signingkey=other@example.invalid",
                  "tag", "-s", "-m", "LOHA v0.0.6", "v0.0.6", env=env)
        self._crafted_tags(root, repo, env)
        # A later commit, so an archive of anything but the verified tag shows.
        (repo / "src" / "loha" / "startup.py").write_text("# after the release\n", encoding="utf-8")
        self._git(repo, "commit", "-qam", "after", env=env)

        return env, repo, signers, fingerprint, self._rejection_cases(root, env, public, fingerprint)

    def test_tag_verifier_prints_a_digest_only_for_the_pinned_signed_tag(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, repo, signers, fingerprint, rejected = self._rejection_fixture(root)
            serial = itertools.count()
            verify = self._tag_verifier(root, repo)

            def run(tag, *, signers=signers, fingerprint=fingerprint, path=env["PATH"], cwd=repo, tmpdir=env["TMPDIR"],
                    revoked=None, sums=None):
                archive = root / f"archive-{next(serial)}.tar"
                result = verify(tag, signers, fingerprint, archive, {**env, "PATH": path, "TMPDIR": tmpdir}, cwd,
                                revoked=revoked, sums=sums)
                self.assertEqual([], list(root.glob("loha-verify.*")), "the private work directory must be removed")
                return result, archive

            for case, (tag, options, message) in rejected.items():
                with self.subTest(case=case):
                    result, archive = run(tag, **options)
                    self.assertEqual(1, result.returncode, result.stderr)
                    self.assertIn(message, result.stderr)
                    self.assertEqual("", result.stdout)
                    self.assertFalse(archive.exists())

            # Run from elsewhere: the block checks the clone it is given, not the current directory.
            result, archive = run("v0.0.1", cwd=root)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest() + "\n", result.stdout)
            startup = subprocess.run(["tar", "-xOf", str(archive), "src/loha/startup.py"],
                                     check=True, capture_output=True, text=True).stdout
            self.assertEqual("# fixture\n", startup)
            # A tag built by hand the way git builds one verifies, so the crafted rejections above are not artefacts.
            self.assertEqual(0, run("v0.1.1")[0].returncode)
            # FINGERPRINT may name the file the official website publishes instead of holding its text.
            published = root / "loha-release-2026.fingerprint.txt"
            published.write_text(fingerprint + "\n", encoding="utf-8")
            result, archive = run("v0.0.1", fingerprint=str(published))
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest() + "\n", result.stdout)
            relative_tmp = root / "relative-tmp"
            relative_tmp.mkdir()
            result, _ = run("v0.0.1", cwd=root, tmpdir="relative-tmp")
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual([], list(relative_tmp.iterdir()))

    def test_tag_verifier_takes_what_is_not_set_from_the_installed_keys_and_refuses_a_revoked_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, repo, public, signers, fingerprint, sign_tag = self._signed_tag_fixture(root)
            sign_tag("v0.0.1", "release")
            verify = self._tag_verifier(root, repo)
            listed = root / "listed"
            listed.write_text(REVOCATION_CASES["the identity among others, with blanks and a CR"][0], encoding="utf-8")
            empty = root / "empty-list"
            empty.touch()
            serial = itertools.count()

            def install(directory, *, signers_text=signers.read_text(encoding="utf-8"), digest=fingerprint, revoked=""):
                install_keys(root / directory / "keys", signers_text, digest, revoked)

            wrong_key = f"loha-release-2026 {public['other']}\n"
            cases = {
                # (installed directories, ALLOWED_SIGNERS, FINGERPRINT, REVOKED, the error or None when it verifies)
                "nothing installed or set": ({}, "", "", "installed", "no LOHA release keys are installed"),
                "only the installed revocation list asked for, and nothing installed": (
                    {}, signers, fingerprint, "installed", "no LOHA release keys are installed"),
                # Left empty, REVOKED would silently mean a list as old as the installed version.
                "REVOKED left empty with keys installed": ({"package": {}}, "", "", "", "set REVOKED"),
                "a source install's keys": ({"source": {}}, "", "", "installed", None),
                "the package's keys before a source install's": (
                    {"package": {"digest": "SHA256:" + "A" * 43}, "source": {}}, "", "", "installed",
                    "fingerprint mismatch"),
                "set files before the installed keys": (
                    {"package": {"signers_text": wrong_key}}, signers, fingerprint, "installed", None),
                "the installed revocation list missing": (
                    {"package": {"revoked": None}}, signers, fingerprint, "installed",
                    "package/keys/revoked does not exist"),
                "an installed fingerprint file missing": (
                    {"package": {"digest": None}}, "", "", "installed", "loha-release-2026.fingerprint does not exist"),
                "an empty installed fingerprint": (
                    {"package": {"digest": ""}}, "", "", "installed", "not a SHA256 key fingerprint"),
                **{f"the installed list: {name}": ({"package": {"revoked": text}}, "", "", "installed",
                                                    "loha-release-2026 has been revoked" if revoked else None)
                   for name, (text, revoked) in REVOCATION_CASES.items()},
                "an identity on the given list": ({"package": {}}, "", "", listed, "loha-release-2026 has been revoked"),
                "the given list instead of the installed one": (
                    {"package": {"revoked": listed.read_text(encoding="utf-8")}}, "", "", empty, None),
            }
            for case, (installed, set_signers, set_fingerprint, set_revoked, error) in cases.items():
                with self.subTest(case=case):
                    for directory in ("package", "source"):
                        shutil.rmtree(root / directory, ignore_errors=True)
                    for directory, options in installed.items():
                        install(directory, **options)
                    archive = root / f"archive-{next(serial)}.tar"
                    result = verify("v0.0.1", set_signers, set_fingerprint, archive, env, root, revoked=set_revoked)
                    if error is None:
                        self.assertEqual(0, result.returncode, result.stderr)
                        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest() + "\n", result.stdout)
                    else:
                        self.assertEqual(1, result.returncode, result.stderr)
                        self.assertIn(error, result.stderr)
                        self.assertEqual("", result.stdout)
                        self.assertFalse(archive.exists())

    def test_tag_verifier_trusts_installed_keys_only_on_a_path_root_alone_controls(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, repo, _, signers, fingerprint, sign_tag = self._signed_tag_fixture(root)
            sign_tag("v0.0.1", "release")
            verify = self._tag_verifier(root, repo)
            reset, cases = key_path_cases(root, signers.read_text(encoding="utf-8"), fingerprint)
            serial = itertools.count()
            for case, (change, owner, error) in cases.items():
                with self.subTest(case=case):
                    reset()
                    if change is not None:
                        change()
                    archive = root / f"archive-{next(serial)}.tar"
                    result = verify("v0.0.1", "", "", archive, env, root, revoked="installed", owner=owner)
                    if error is None:
                        self.assertEqual(0, result.returncode, result.stderr)
                    else:
                        self.assertEqual(1, result.returncode, result.stderr)
                        self.assertIn(error, result.stderr)
                        self.assertEqual("", result.stdout)
                        self.assertFalse(archive.exists())

    def test_tag_verifier_checks_the_key_files_as_the_downloader_does(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, repo, public, _, fingerprint, sign_tag = self._signed_tag_fixture(root)
            sign_tag("v0.0.1", "release")
            verify = self._tag_verifier(root, repo)
            for case, (signers_text, digest, error) in key_file_cases(public, fingerprint).items():
                with self.subTest(case=case):
                    shutil.rmtree(root / "package", ignore_errors=True)
                    install_keys(root / "package" / "keys", signers_text, digest, "")
                    archive = root / f"archive-{case}.tar"
                    result = verify("v0.0.1", "", "", archive, env, root)
                    self.assertEqual(1, result.returncode, result.stderr)
                    self.assertIn(error, result.stderr)
                    self.assertFalse(archive.exists())

    def test_tag_verifier_reads_the_revocation_list_of_the_clones_default_branch(self):
        # As the downloader reads the platform's default branch: a tag cannot list an identity revoked after it.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, repo, _, signers, fingerprint, sign_tag = self._signed_tag_fixture(root)
            sign_tag("v0.0.1", "release")
            verify = self._tag_verifier(root, repo)
            install_keys(root / "package" / "keys", signers.read_text(encoding="utf-8"), fingerprint, "")
            serial = itertools.count()

            def run(revoked):
                archive = root / f"archive-{next(serial)}.tar"
                return verify("v0.0.1", signers, fingerprint, archive, env, root, revoked=revoked), archive

            for name, (text, listed) in REVOCATION_CASES.items():
                for revoked in (None, "installed"):
                    with self.subTest(case=name, revoked=revoked):
                        self._platform_revoked(repo, env, text.encode())
                        result, archive = run(revoked)
                        if listed:
                            self.assertEqual(1, result.returncode, result.stderr)
                            self.assertIn("loha-release-2026 has been revoked", result.stderr)
                            self.assertEqual("", result.stdout)
                            self.assertFalse(archive.exists())
                        else:
                            self.assertEqual(0, result.returncode, result.stderr)
            # A clone without origin/main, or whose origin/main lacks the list, is refused; the local main is not
            # read in its place.
            self._platform_revoked(repo, env, b"")
            without_list = self._commit(repo, env, {"README.md": b"# fixture\n"})
            for case, change in (("no origin/main", ("update-ref", "-d", "refs/remotes/origin/main")),
                                 ("no list on origin/main", ("update-ref", "refs/remotes/origin/main", without_list))):
                with self.subTest(case=case):
                    self._git(repo, *change, env=env)
                    result, archive = run(None)
                    self.assertEqual(1, result.returncode, result.stderr)
                    self.assertIn('cannot read release/keys/revoked on origin/main', result.stderr)
                    self.assertIn('git -C "$SOURCE_REPO" fetch origin', result.stderr)
                    self.assertFalse(archive.exists())

    def test_tag_block_pasted_into_an_interactive_shell_keeps_it_and_leaves_nothing_behind(self):
        block = (self.repo_root / self.TAG_BLOCK).read_text(encoding="utf-8")
        version = re.search(r"LOHA_VERSION=([^\n]+)", block).group(1)
        digest_line = 'printf "DIGEST %s\\n" "$EXPECTED_SHA256"\n'
        for shell in ("bash", "sh"):
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                env, repo, _, signers, fingerprint, sign_tag = self._signed_tag_fixture(root)
                sign_tag(f"v{version}", "release")
                filled = self._filled_tag_block(root, repo, signers, fingerprint)
                kept = root / "kept"
                kept.mkdir()
                (kept / "file").touch()
                # A link and a file of the block's own name, which the block did not make.
                (root / "loha-source.linked").symlink_to(kept)
                (root / "loha-source.a-file").touch()

                def paste(script):
                    # An interactive shell survives SIGINT, which this trap stands for; -e is off, as it is there.
                    # A shell cannot trap a signal ignored when it started, as SIGINT is under a background test
                    # run, so the shell starts with the default action.
                    result = subprocess.run([shell, "-u", "-c", "trap 'echo INTERRUPTED' INT\n" + script],
                                            capture_output=True, text=True, env=env, timeout=120,
                                            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
                    left = [path for path in root.glob("loha-source.??????") if path.is_dir() and not path.is_symlink()]
                    self.assertEqual([], left, result.stderr)
                    return result

                interrupted = paste(filled + "kill -INT $$\n" + digest_line)
                self.assertEqual(0, interrupted.returncode, interrupted.stderr)
                self.assertRegex(interrupted.stdout, r"INTERRUPTED\nDIGEST [0-9a-f]{64}\n$")
                # Pasted twice, the second paste removes the directory of the first before it makes its own.
                twice = paste(filled + "first=$ARCHIVE_DIR\n" + filled + '[ ! -e "$first" ] && echo REMOVED\n')
                self.assertEqual(0, twice.returncode, twice.stderr)
                self.assertIn("REMOVED", twice.stdout)
                for other in (kept, root / "loha-source.linked", root / "loha-source.a-file"):
                    with self.subTest(archive_dir=other.name):
                        result = paste(f"ARCHIVE_DIR={shlex.quote(str(other))}\n" + filled + digest_line)
                        self.assertRegex(result.stdout, r"DIGEST [0-9a-f]{64}\n")
                        self.assertTrue((kept / "file").exists(), "a directory the block did not make is kept")
                        self.assertTrue((root / "loha-source.linked").is_symlink())
                        self.assertTrue((root / "loha-source.a-file").is_file())

    def test_downloader_and_tag_verifier_share_their_common_checks_verbatim(self):
        # Each is pasted or run on its own, so each carries its own copy; the copies must not drift apart.
        pattern = r"^({name}\(\) \{{\n.*?^\}}\n)"
        texts = {path: (self.repo_root / path).read_text(encoding="utf-8")
                 for path in (self.TAG_BLOCK, "release/verify/get.txt")}
        for name in ("check_level", "check_keys_dir", "no_match"):
            with self.subTest(function=name):
                copies = {path: re.findall(pattern.format(name=name), text, re.MULTILINE | re.DOTALL)
                          for path, text in texts.items()}
                self.assertEqual([1, 1], [len(found) for found in copies.values()], name)
                first, second = (found[0] for found in copies.values())
                self.assertEqual(first, second, name)

    def test_tag_verifier_archives_only_the_signed_commit(self):
        # Refs, including refs/replace, come from the network; the archive must still hold only what the release
        # key signed. System and global git configuration must not change the bytes either, so the archive equals
        # running git archive on the signed commit with no git configuration at all.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, repo, _, signers, fingerprint, sign_tag = self._signed_tag_fixture(root)
            commit = self._git(repo, "rev-parse", "HEAD", env=env)
            sign_tag("v1.0.0", "release")
            evil = self._commit(repo, env, {"src/loha/startup.py": b"EVIL\n"})
            clean = {**env, "HOME": str(root / "empty-home"), "GIT_CONFIG_NOSYSTEM": "1", "GIT_NO_REPLACE_OBJECTS": "1"}
            reference = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", commit],
                                       check=True, capture_output=True, env=clean).stdout
            ssh, tag = self._tag_builder(root, repo, env)
            # Only a holder of the release key could make this object; it shows that replacement objects are
            # already off when the tag itself is read.
            evil_tag = tag("v1.0.0", b"LOHA v1.0.0\n", ssh("release"), target=evil, ref=False)
            good_tag = self._git(repo, "rev-parse", "refs/tags/v1.0.0", env=env)
            unsafe = commit[:12] + '";import-os;os.system("id")#'
            substituted = self._commit(repo, env, {".gitattributes": b"v.py export-subst\n", "v.py": b'REFS = "$Format:%D$"\n'})
            sign_tag("v1.0.1", "release", substituted)
            self._git(repo, "branch", unsafe, substituted, env=env)
            nested = self._commit(repo, env, {"sub/.gitattributes": b"v.py export-subst\n", "sub/v.py": b"$Format:%D$\n"})
            sign_tag("v1.0.2", "release", nested)
            # git lists a path with a tab in quotes unless asked for NUL-separated names.
            quoted = self._commit(repo, env, {"a\tb/.gitattributes": b"v.py export-subst\n", "a\tb/v.py": b"$Format:%D$\n"})
            sign_tag("v1.0.3", "release", quoted)
            umask_config = root / "umask.gitconfig"
            ignore_all = root / "ignore-all"
            ignore_all.write_text("* export-ignore\n", encoding="utf-8")
            umask_config.write_text(f"[tar]\n\tumask = 0\n[core]\n\tattributesFile = {ignore_all}\n", encoding="utf-8")
            home = root / "home"
            (home / ".config" / "git").mkdir(parents=True)
            shutil.copy(umask_config, home / ".gitconfig")
            xdg = root / "xdg"
            (xdg / "git").mkdir(parents=True)
            (xdg / "git" / "config").write_text("[tar]\n\tumask = 0\n", encoding="utf-8")
            shutil.copy(ignore_all, xdg / "git" / "attributes")
            # git that records the HOME it was given, then runs the real git.
            recorder = root / "recorder"
            recorder.mkdir()
            (recorder / "git").write_text(f'#!/bin/sh\nprintf "%s\\n" "$HOME" >> {root}/homes\nexec /usr/bin/git "$@"\n',
                                          encoding="utf-8")
            (recorder / "git").chmod(0o755)
            (root / "relative-tmp").mkdir()

            def replace(original, replacement):
                return (lambda: self._git(repo, "replace", original, replacement, env=env),
                        lambda: self._git(repo, "replace", "-d", original, env=env))

            accepted = {
                "replaced commit": ({}, replace(commit, evil)),
                "replaced tree": ({}, replace(f"{commit}^{{tree}}", f"{evil}^{{tree}}")),
                "replaced file blob": ({}, replace(f"{commit}:src/loha/startup.py", f"{evil}:src/loha/startup.py")),
                "replaced tag object": ({}, replace(good_tag, evil_tag)),
                "global configuration in HOME": ({"HOME": str(home)}, None),
                "global configuration under XDG_CONFIG_HOME": ({"XDG_CONFIG_HOME": str(xdg)}, None),
                "GIT_CONFIG_GLOBAL": ({"GIT_CONFIG_GLOBAL": str(umask_config)}, None),
                "system configuration": ({"GIT_CONFIG_NOSYSTEM": "", "GIT_CONFIG_SYSTEM": str(umask_config)}, None),
                "relative TMPDIR": ({"TMPDIR": "relative-tmp", "PATH": f"{recorder}:{env['PATH']}"}, None),
            }
            serial = itertools.count()
            verify = self._tag_verifier(root, repo)
            for case, (variables, setup) in accepted.items():
                with self.subTest(case=case):
                    archive = root / f"archive-{next(serial)}.tar"
                    if setup:
                        setup[0]()
                    try:
                        result = verify("v1.0.0", signers, fingerprint, archive, {**env, **variables}, root)
                    finally:
                        if setup:
                            setup[1]()
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertEqual(reference, archive.read_bytes())
                    self.assertEqual(hashlib.sha256(reference).hexdigest() + "\n", result.stdout)
            homes = (root / "homes").read_text(encoding="utf-8").split()
            self.assertTrue(homes)
            self.assertTrue(all(path.startswith("/") for path in homes), homes)

            for case, name in (("export-subst would expand local ref names", "v1.0.1"),
                               ("nested .gitattributes", "v1.0.2"), ("quoted directory name", "v1.0.3")):
                with self.subTest(case=case):
                    archive = root / f"archive-{next(serial)}.tar"
                    result = verify(name, signers, fingerprint, archive, env, root)
                    self.assertEqual(1, result.returncode, result.stderr)
                    self.assertIn("contains a .gitattributes file", result.stderr)
                    self.assertFalse(archive.exists())
                    self.assertEqual("", result.stdout)

    def test_manual_loads_the_compared_root_install_and_hands_it_the_verified_digest(self):
        # Both manuals must give the same load block and the same privileged command lines, so the one run here is
        # the one every reader runs.
        loads = {relative: self._manual_block(relative, self.LOAD_PATTERN) for relative in self.MANUALS}
        self.assertEqual(loads["MANUAL.md"], loads["MANUAL_zh_CN.md"])
        runs = {relative: [line for line in (self.repo_root / relative).read_text(encoding="utf-8").splitlines()
                           if line.startswith("sudo sh -eu -c ")] for relative in self.MANUALS}
        self.assertEqual(runs["MANUAL.md"], runs["MANUAL_zh_CN.md"])
        self.assertEqual([self.RUN_LINE + suffix for suffix in (
            "", " --non-interactive --config /root/loha.conf", " --non-interactive --dry-run", " --uninstall")],
            runs["MANUAL.md"])
        load = loads["MANUAL.md"]
        site_line = "ROOT_INSTALL_SITE=root-install.site.txt\n"
        self.assertTrue(load.startswith(site_line), load)
        version = re.search(r"LOHA_VERSION=([^\n]+)", (self.repo_root / self.TAG_BLOCK).read_text(encoding="utf-8")).group(1)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, repo, _, signers, fingerprint, sign_tag = self._signed_tag_fixture(root)
            sign_tag(f"v{version}", "release")
            root_install = self._root_install(root)
            clone = root / "clone"
            (clone / "release" / "verify").mkdir(parents=True)
            (clone / self.ROOT_INSTALL).write_text(root_install, encoding="utf-8")
            (root / "root-install.site.txt").write_text(root_install, encoding="utf-8")
            (root / "changed.site.txt").write_text(root_install + "echo CHANGED\n", encoding="utf-8")
            verified = self._filled_tag_block(root, repo, signers, fingerprint)
            unverified = self._filled_tag_block(root, repo, signers, "SHA256:" + "A" * 43)

            def paste(tag_block, site=site_line, source=clone, loaded=True, options=("-u",)):
                # -e is off, as in an interactive shell, which goes on after a step fails.
                script = (tag_block + f"SOURCE_REPO={shlex.quote(str(source))}\n"
                          + (load.replace(site_line, site) if loaded else "")
                          + self.RUN_LINE.removeprefix("sudo ") + " --non-interactive --dry-run\n")
                result = subprocess.run(["bash", *options, "-c", script], cwd=root, capture_output=True, text=True,
                                        env=env, timeout=120)
                self.assertEqual([], list(root.glob("stage.*")), result.stderr)
                self.assertEqual([], list(root.glob("loha-source.*")), result.stderr)
                return result

            failed = paste(unverified)
            self.assertEqual(1, failed.returncode, failed.stderr)
            self.assertIn("fingerprint mismatch", failed.stderr)
            self.assertIn("no verified digest", failed.stderr)
            for case, site, source in (
                ("the website copy differs", "ROOT_INSTALL_SITE=changed.site.txt\n", clone),
                ("the website copy is missing", "ROOT_INSTALL_SITE=missing.site.txt\n", clone),
                ("ROOT_INSTALL_SITE is empty", "ROOT_INSTALL_SITE=\n", clone),
                ("ROOT_INSTALL_SITE is unset", "unset ROOT_INSTALL_SITE\n", clone),
                ("the clone has no copy", site_line, root / "missing-clone"),
            ):
                with self.subTest(case=case):
                    refused = paste(verified, site, source)
                    self.assertEqual(1, refused.returncode, refused.stderr)
                    self.assertEqual(2, refused.stderr.count("root-install.txt differs from the website copy or "
                                                             "cannot be read; run neither"), refused.stderr)
                    self.assertNotIn("CHANGED", refused.stdout + refused.stderr)
            # Without -u, as in a default interactive shell, a run line pasted before the load block still stops.
            for options in ((), ("-u",)):
                with self.subTest(case="not loaded", options=options):
                    skipped = paste(verified, loaded=False, options=options)
                    self.assertNotEqual(0, skipped.returncode, skipped.stderr)
                    self.assertIn("ROOT_INSTALL: not loaded", skipped.stderr)
            accepted = paste(verified)
            self.assertEqual(0, accepted.returncode, accepted.stderr)
            self.assertNotIn("ERROR", accepted.stderr)

    def test_tag_block_works_in_an_existing_clone_after_fetch(self):
        # The release tag is published after the user cloned; fetching it also brings replacement refs from the
        # remote, as a clone configured to fetch refs/replace/* would. The block, run in that existing clone, must
        # still archive exactly the signed commit.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, origin, _, signers, fingerprint, sign_tag = self._signed_tag_fixture(root)
            clone = root / "clone"
            subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True, env=env)
            commit = self._git(origin, "rev-parse", "HEAD", env=env)
            sign_tag("v1.0.0", "release")
            evil = self._commit(origin, env, {"src/loha/startup.py": b"EVIL\n"})
            self._git(origin, "replace", commit, evil, env=env)
            self._git(clone, "fetch", "-q", "--tags", "origin", "+refs/replace/*:refs/replace/*", env=env)
            self.assertEqual(evil, self._git(clone, "rev-parse", f"refs/replace/{commit}", env=env))
            clean = {**env, "HOME": str(root / "empty-home"), "GIT_CONFIG_NOSYSTEM": "1", "GIT_NO_REPLACE_OBJECTS": "1"}
            reference = subprocess.run(["git", "-C", str(origin), "archive", "--format=tar", commit],
                                       check=True, capture_output=True, env=clean).stdout
            archive = root / "source.tar"
            result = self._tag_verifier(root, clone)("v1.0.0", signers, fingerprint, archive, env, root)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(hashlib.sha256(reference).hexdigest() + "\n", result.stdout)
            self.assertEqual(reference, archive.read_bytes())

    def test_verification_blocks_have_one_copy_each(self):
        # The official website publishes the tag block and the privileged install step for every version, and
        # readers compare their copy with it, so each is one file the manuals link to. The package is verified by
        # release/verify/get.txt instead of a block in the manuals.
        block = (self.repo_root / self.TAG_BLOCK).read_text(encoding="utf-8")
        self.assertTrue(block.startswith("LOHA_VERSION=") and block.endswith("\n"), self.TAG_BLOCK)
        self.assertNotIn("```", block)
        root_install = (self.repo_root / self.ROOT_INSTALL).read_text(encoding="utf-8")
        self.assertTrue(root_install.startswith("# ") and root_install.endswith("\n"), self.ROOT_INSTALL)
        self.assertNotIn("```", root_install)
        for relative in self.MANUALS:
            text = (self.repo_root / relative).read_text(encoding="utf-8")
            self.assertNotIn("LOHA_VERSION=", text, relative)
            self.assertIn(f"]({self.TAG_BLOCK})", text, relative)
            self.assertNotIn("DEB_VERSION=", text, relative)
            self.assertIn("](release/verify/get.txt)", text, relative)
            self.assertNotIn("trusted_archive", text, relative)
            self.assertNotIn("sudo sh -eu -c '", text, relative)
            self.assertIn(f"]({self.ROOT_INSTALL})", text, relative)

    ROOT_INSTALL = "release/verify/root-install.txt"
    LOAD_PATTERN = r"```bash\n(ROOT_INSTALL_SITE=.*?\nfi\n)```"
    RUN_LINE = ('sudo sh -eu -c "${ROOT_INSTALL:?not loaded; compare root-install.txt with the website copy first}" '
                'loha-root-install "$ARCHIVE_PATH" "$EXPECTED_SHA256"')
    STAGE_TEMPLATE = "/tmp/loha-source.XXXXXX"

    def _root_install(self, root):
        """release/verify/root-install.txt with its stage made under root instead of /tmp."""
        text = (self.repo_root / self.ROOT_INSTALL).read_text(encoding="utf-8")
        self.assertEqual(1, text.count(self.STAGE_TEMPLATE), self.ROOT_INSTALL)
        return text.replace(self.STAGE_TEMPLATE, f"{root}/stage.XXXXXX")

    def test_root_install_installs_only_the_verified_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(root),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Release Test",
                "GIT_AUTHOR_EMAIL": "release@example.invalid",
                "GIT_COMMITTER_NAME": "Release Test",
                "GIT_COMMITTER_EMAIL": "release@example.invalid",
            }
            repo = root / "repo"
            (repo / "src" / "loha").mkdir(parents=True)
            (repo / "src" / "loha" / "startup.py").write_text(
                "import os, stat, sys\n"
                "print('STARTUP', *sys.argv[1:])\n"
                "print('MODE', oct(stat.S_IMODE(os.stat(__file__).st_mode)))\n"
                "print('FLAGS', sys.flags.isolated, sys.flags.no_site)\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q", str(repo)], check=True, env=env)
            self._git(repo, "add", ".", env=env)
            self._git(repo, "commit", "-qm", "fixture", env=env)
            archive = root / "source.tar"
            self._git(repo, "archive", "--format=tar", "-o", str(archive), "HEAD", env=env)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            script = self._root_install(root)
            # Root must find its tools only in root-owned system directories, never under /usr/local.
            self.assertEqual(["PATH=/usr/sbin:/usr/bin:/sbin:/bin"],
                             [line for line in script.splitlines() if line.startswith("PATH=")])

            def run(expected, source=archive):
                # As the manuals run it: the text on the command line, then the archive, the digest and arguments.
                return self._run_bounded(["sh", "-eu", "-c", script, "loha-root-install", str(source), expected,
                                          "--non-interactive", "--dry-run"], env, 30,
                                         f"the privileged step blocked on {source}")

            link = root / "link.tar"
            link.symlink_to(archive)
            fifo = root / "fifo.tar"
            os.mkfifo(fifo)
            for source in (link, fifo):
                refused = run(digest, source)
                self.assertNotEqual(0, refused.returncode, source)
                self.assertIn("not a regular file", refused.stderr, source)
                self.assertNotIn("STARTUP", refused.stdout)
                self.assertEqual([], list(root.glob("stage.*")))
            # A regular file larger than any real archive is cut short, so its digest cannot match.
            oversized = root / "oversized.tar"
            shutil.copyfile(archive, oversized)
            os.truncate(oversized, 64 * 1024 * 1024 + 1)
            truncated = run(hashlib.sha256(oversized.read_bytes()).hexdigest(), oversized)
            self.assertNotEqual(0, truncated.returncode)
            self.assertIn("changed before installation", truncated.stderr)
            self.assertNotIn("STARTUP", truncated.stdout)
            self.assertEqual([], list(root.glob("stage.*")))

            for expected in ("", "z" * 64):
                missing = run(expected)
                self.assertNotEqual(0, missing.returncode)
                self.assertIn("no verified digest", missing.stderr)
                self.assertEqual([], list(root.glob("stage.*")))
            rejected = run("0" * 64)
            self.assertNotEqual(0, rejected.returncode)
            self.assertIn("changed before installation", rejected.stderr)
            self.assertNotIn("STARTUP", rejected.stdout)
            self.assertEqual([], list(root.glob("stage.*")), "stage must be removed")

            accepted = run(digest)
            self.assertEqual(0, accepted.returncode, accepted.stderr)
            self.assertIn("STARTUP loha.install --non-interactive --dry-run", accepted.stdout)
            self.assertIn("MODE 0o644", accepted.stdout)
            self.assertIn("FLAGS 1 1", accepted.stdout)
            self.assertEqual([], list(root.glob("stage.*")), "stage must be removed")

    def _source_tree_sha256(self, *arguments, env=None):
        return subprocess.run(["python3", "-I", str(self.repo_root / "scripts" / "source_tree_sha256.py"), *arguments],
                              capture_output=True, text=True, env=env)

    def test_source_tree_digest_script_prints_the_digest_or_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, repo, _, _, _, _ = self._signed_tag_fixture(root)
            commit = self._git(repo, "rev-parse", "HEAD", env=env)
            # Every tracked entry adds its mode, path and blob SHA-256, each prefixed with its 8-byte big-endian length.
            expected = hashlib.sha256()
            for path in ("README.md", "src/loha/startup.py"):
                mode = self._git(repo, "ls-tree", commit, path, env=env).split()[0].encode()
                blob = hashlib.sha256((repo / path).read_bytes()).digest()
                for field in (mode, path.encode(), blob):
                    expected.update(len(field).to_bytes(8, "big") + field)
            printed = self._source_tree_sha256(str(repo), commit, env=env)
            self.assertEqual((0, f"Source-Tree-SHA256: {expected.hexdigest()}\n", ""),
                             (printed.returncode, printed.stdout, printed.stderr))

            for arguments in ((), (str(repo),), (str(repo), commit, "extra")):
                with self.subTest(arguments=arguments):
                    refused = self._source_tree_sha256(*arguments, env=env)
                    self.assertEqual((2, ""), (refused.returncode, refused.stdout))
                    self.assertIn("usage:", refused.stderr)

            # A gitlink is not a file the archive can carry, so the tree is refused rather than hashed without it.
            index_env = {**env, "GIT_INDEX_FILE": str(repo / ".git" / "fixture-index")}
            self._git(repo, "update-index", "--add", "--cacheinfo", f"160000,{commit},module", env=index_env)
            with_gitlink = self._git(repo, "commit-tree", "-m", "gitlink", self._git(repo, "write-tree", env=index_env), env=env)
            for revision in ("0" * 40, with_gitlink):
                with self.subTest(revision=revision):
                    failed = self._source_tree_sha256(str(repo), revision, env=env)
                    self.assertEqual((1, ""), (failed.returncode, failed.stdout))
                    self.assertTrue(failed.stderr.startswith("source_tree_sha256.py: "), failed.stderr)

    def test_source_tree_digest_ignores_replacement_refs(self):
        # A replacement ref makes git show other bytes for an object; the digest is of the commit's own tree.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, repo, _, _, _, _ = self._signed_tag_fixture(root)
            env = {key: value for key, value in env.items() if key != "GIT_NO_REPLACE_OBJECTS"}
            commit = self._git(repo, "rev-parse", "HEAD", env=env)
            before = self._source_tree_sha256(str(repo), commit, env=env)
            blob = self._git(repo, "rev-parse", f"{commit}:src/loha/startup.py", env=env)
            (root / "other").write_text("replaced\n", encoding="utf-8")
            other = self._git(repo, "hash-object", "-w", str(root / "other"), env=env)
            self._git(repo, "replace", blob, other, env=env)
            self.assertEqual("replaced", self._git(repo, "cat-file", "blob", blob, env=env))

            after = self._source_tree_sha256(str(repo), commit, env=env)

            self.assertEqual(0, before.returncode, before.stderr)
            self.assertEqual((0, before.stdout), (after.returncode, after.stdout))

    def test_release_trust_source_tree_digest_runs_from_the_verified_archive(self):
        for relative in ("docs/release-trust.md", "docs/release-trust_zh_CN.md"):
            block = self._manual_block(relative, r"```bash\n(CHECK_DIR=.*?\n)```")
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                env, repo, _, signers, fingerprint, _ = self._signed_tag_fixture(root)
                (repo / "scripts").mkdir()
                shutil.copy(self.repo_root / "scripts" / "source_tree_sha256.py", repo / "scripts")
                self._git(repo, "add", "scripts", env=env)
                self._git(repo, "commit", "-qm", "digest", env=env)
                commit = self._git(repo, "rev-parse", "HEAD", env=env)
                computed = self._source_tree_sha256(str(repo), commit, env=env)
                self.assertEqual(0, computed.returncode, computed.stderr)
                digest = computed.stdout.removeprefix("Source-Tree-SHA256: ").strip()
                ssh, tag = self._tag_builder(root, repo, env)
                tag("v1.0.0", f"LOHA 1.0.0\n\nVersion: 1.0.0\nSource-Tree-SHA256: {digest}\n".encode(), ssh("release"))
                archive = root / "source.tar"
                verified = self._tag_verifier(root, repo)("v1.0.0", signers, fingerprint, archive, env, root)
                self.assertEqual(0, verified.returncode, verified.stderr)
                # Move HEAD on and change the work tree's digest code, so only the verified archive and the archived
                # commit give the signed digest.
                (repo / "later").write_text("later\n", encoding="utf-8")
                self._git(repo, "add", "later", env=env)
                self._git(repo, "commit", "-qm", "later", env=env)
                (repo / "scripts" / "source_tree_sha256.py").write_text(
                    "print('Source-Tree-SHA256: from the work tree')\n", encoding="utf-8")
                prefix = f"SOURCE_REPO={repo}\nLOHA_TAG=v1.0.0\nARCHIVE_PATH={archive}\n"
                result = subprocess.run(["bash", "-eu", "-c", prefix + block], capture_output=True, text=True, env=env)
                self.assertEqual(0, result.returncode, f"{relative}: {result.stderr}")
                self.assertEqual([f"Source-Tree-SHA256: {digest}"] * 2, result.stdout.splitlines(), relative)
                self.assertEqual([], list(root.glob("tmp*")), f"{relative}: the check directory must be removed")


if __name__ == "__main__":
    unittest.main()
