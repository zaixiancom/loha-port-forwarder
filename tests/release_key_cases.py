"""Cases for the release-key checks that release/verify/verify-tag.txt and release/verify/get.txt both make.

Each script carries its own copy of these checks, since each runs on its own; both are tested with these same
tables, so neither copy can be loosened alone.
"""

import os
import shutil

IDENTITY = "loha-release-2026"


def install_keys(keys, signers_text, digest, revoked):
    """Key files in keys as an install leaves them: the directory and its parent 0755, each file 0644."""
    keys.mkdir(parents=True)
    (keys / f"{IDENTITY}.allowed_signers").write_text(signers_text, encoding="utf-8")
    if digest is not None:
        (keys / f"{IDENTITY}.fingerprint").write_text(digest + "\n", encoding="utf-8")
    if revoked is not None:
        (keys / "revoked").write_text(revoked, encoding="utf-8")
    for path in (keys.parent, keys):
        path.chmod(0o755)
    for path in keys.iterdir():
        path.chmod(0o644)


def key_file_cases(public, fingerprint):
    """Each case as (allowed_signers text, fingerprint, expected error) for the identity's key files."""
    good = f"{IDENTITY} {public['release']}\n"
    return {
        "allowed_signers with two keys": (good + f"{IDENTITY} {public['other']}\n", fingerprint, "exactly one key"),
        # wc -l counts newlines, so a second line without one is easy to miss.
        "two keys, the second without a final newline": (
            good + f"{IDENTITY} {public['other']}", fingerprint, "exactly one key"),
        "release identity mismatch": (f"someone-else {public['release']}\n", fingerprint, f"not {IDENTITY}"),
        "options line": (f"{IDENTITY} namespaces=\"git\" {public['other']}\n", fingerprint,
                         "does not hold an ssh-ed25519 key"),
        "unparsable key": (f"{IDENTITY} ssh-ed25519 AAAAgarbage\n", fingerprint, "cannot compute the fingerprint"),
        "fingerprint mismatch": (good, "SHA256:" + "A" * 43, "fingerprint mismatch"),
        "an empty fingerprint": (good, "", "not a SHA256 key fingerprint"),
        "fingerprint, a newline, and the fingerprint again": (
            good, f"{fingerprint}\n{fingerprint}", "not a SHA256 key fingerprint"),
        "truncated fingerprint": (good, fingerprint[:-1], "not a SHA256 key fingerprint"),
        "fingerprint with a foreign character": (good, fingerprint[:-1] + "!", "not a SHA256 key fingerprint"),
        "fingerprint without the SHA256 prefix": (good, fingerprint[len("SHA256:"):], "not a SHA256 key fingerprint"),
    }


# Each revocation list as (its text, whether it revokes the identity).
REVOCATION_CASES = {
    "an empty list": ("", False),
    "the identity among others, with blanks and a CR": (f"loha-release-2025\n  {IDENTITY} \r\n", True),
    "only other identities": (f"{IDENTITY}0\nloha-release\n", False),
}


def _remove(path):
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def key_path_cases(root, signers_text, fingerprint):
    """Each case as (change, owner, expected error or None) for keys installed under root/package and root/source.

    reset() installs good keys in both, so a fallback to the source install's keys would succeed, after which
    change() breaks the package's. owner is the uid the script under test accepts besides root; 0 keeps the script
    as written, which a test not running as root cannot satisfy.
    """
    package, elsewhere = root / "package" / "keys", root / "elsewhere"
    signers = package / f"{IDENTITY}.allowed_signers"

    def reset():
        for path in (root / "package", root / "source", elsewhere):
            _remove(path)
        for keys in (package, root / "source" / "keys"):
            install_keys(keys, signers_text, fingerprint, "")

    def relink(path):
        path.rename(elsewhere)
        path.symlink_to(elsewhere)

    def replace_with_file(path):
        shutil.rmtree(path)
        path.write_text("", encoding="utf-8")

    def replace_with_dangling_link(path):
        shutil.rmtree(path)
        path.symlink_to(root / "missing")

    uid = os.getuid()
    cases = {
        "the installed keys": (None, uid, None),
        "a key directory not owned by root": (None, 0, "is not owned by root"),
        "a group-writable key directory": (lambda: package.chmod(0o775), uid, f"{package} is writable by group or others"),
        "a group-writable ancestor": (lambda: package.parent.chmod(0o775), uid,
                                      f"{package.parent} is writable by group or others"),
        "a key file others can write": (lambda: (package / "revoked").chmod(0o646), uid,
                                        f"{package}/revoked is writable by group or others"),
        "the key directory a symbolic link": (lambda: relink(package), uid, f"{package} is a symbolic link"),
        "an ancestor a symbolic link": (lambda: relink(package.parent), uid, f"{package.parent} is a symbolic link"),
        "a key file a symbolic link": (lambda: relink(signers), uid, f"{signers} is a symbolic link"),
        "the package path a file": (lambda: replace_with_file(package), uid, f"{package} is not a directory"),
        "the package path a dangling link": (lambda: replace_with_dangling_link(package), uid,
                                             f"{package} is a symbolic link"),
    }
    if os.geteuid() == 0:
        del cases["a key directory not owned by root"]  # As root, every file the test makes is owned by root.
    return reset, cases

