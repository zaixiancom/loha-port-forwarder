"""Print the Source-Tree-SHA256 that a release tag message records for a commit.

Usage: python3 -I scripts/source_tree_sha256.py REPO REVISION

It runs git with GIT_NO_REPLACE_OBJECTS=1, so replacement refs cannot change the tree it reads.
It uses only the standard library, so it runs from an extracted release archive as is.
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path


def _git_bytes(repo_root: Path, *arguments: str) -> bytes:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=repo_root,
        check=False,
        capture_output=True,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
    )
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip() or "git command failed"
        raise ValueError(detail)
    return completed.stdout


def compute_source_tree_sha256(repo_root: Path, revision: str) -> str:
    """Hash tracked paths, modes, and blob bytes without depending on commit history."""
    listing = _git_bytes(repo_root, "ls-tree", "-rz", "--full-tree", revision)
    digest = hashlib.sha256()
    entry_count = 0

    def add_field(value: bytes) -> None:
        digest.update(len(value).to_bytes(8, byteorder="big"))
        digest.update(value)

    for record in listing.split(b"\0"):
        if not record:
            continue
        try:
            metadata, path = record.split(b"\t", 1)
            mode, object_type, object_id = metadata.split(b" ", 2)
        except ValueError as exc:
            raise ValueError("Git tree contains an invalid entry") from exc
        if object_type != b"blob":
            raise ValueError("source tree may contain only tracked files and symbolic links")
        blob = _git_bytes(repo_root, "cat-file", "blob", object_id.decode("ascii"))
        add_field(mode)
        add_field(path)
        add_field(hashlib.sha256(blob).digest())
        entry_count += 1
    if entry_count == 0:
        raise ValueError("source tree must not be empty")
    return digest.hexdigest()


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: source_tree_sha256.py REPO REVISION", file=sys.stderr)
        return 2
    try:
        digest = compute_source_tree_sha256(Path(argv[0]), argv[1])
    except (OSError, ValueError) as exc:
        print(f"source_tree_sha256.py: {exc}", file=sys.stderr)
        return 1
    print(f"Source-Tree-SHA256: {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
