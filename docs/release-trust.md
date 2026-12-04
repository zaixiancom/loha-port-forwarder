# Release Trust and Source Builds

English | [简体中文](release-trust_zh_CN.md)

This document explains how to verify an official LOHA release, what a successful verification proves, and where the privilege boundary lies when you install from source. The step-by-step procedures are in the manual: [Install From the Debian Package](../MANUAL.md#install-from-the-debian-package) for the package, and [Interactive Install](../MANUAL.md#interactive-install) for source. This document covers the reasoning behind those steps and what the manual leaves out: what counts as an official release, how keys are rotated and revoked, and how to check the source-tree digest and rebuild the Debian package yourself.

LOHA is released as signed Git tags in the public repository on its official platforms. There is currently one official platform: GitHub. On GitHub, `dev` is the public integration branch and the only public pull-request entry; the default branch, `main`, points to the commit of the latest release. Each release also carries a Debian package built from the tag and signed with the same key. There is currently no wheel bundle, no package-index release, no apt repository, and no public mirror; until this document says otherwise, any wheel or bundle that claims to be LOHA is not an official release.

## Threat assumptions

- The official website, `https://loha.zaixian.com/verify/`, and an official platform may each be compromised, but not the website and the platform you use at the same time.
- The release key is kept offline and may still leak; see [Key rotation and incident handling](#key-rotation-and-incident-handling).
- Your own account and host are outside what this verification can protect: whoever can run programs as you can already capture your `sudo` password and the like.

One rule follows from these, and it runs through every step below: **before anything runs, the material it uses must be the same on the official website and on the platform you use.** When only one of the two has been changed, they disagree and nothing runs. The website is not "the one trusted source"; it is the second channel that the platform is checked against.

What the rule achieves: someone who has compromised only the website, or only the platform, can neither get you to install something substituted nor quietly steer you to an older version. The most they can do is make verification fail so that you cannot install. What it cannot do (the residual risks):

- the website and the platform you use are both compromised at the time of your first use;
- you copy a tampered entry command without noticing that both of its addresses are wrong;
- a program running as your account replaces the package after verification and before installation;
- a newer release is withheld in both places at once, which cannot be noticed.

## Release readiness

A development branch, an untagged commit, an Actions artifact, a lightweight or unsigned tag, a checksum without a trusted signature, or a file a maintainer shared privately is not an official release.

An official release binds all of the following to one version and one source tree:

- a strictly formatted annotated tag `vX.Y.Z`, signed with the release key, whose tag object also records the name `vX.Y.Z`;
- the commit the tag points to, whose `pyproject.toml` and `src/loha/version.py` carry the same version;
- a tag message that records the version and, on a line of the form `Source-Tree-SHA256: <64 hex digits>`, a digest of the source tree that is independent of commit history;
- the release page for that tag on the official platform (on GitHub, the GitHub Release), with the release notes (this is what `loha update check` reads) and exactly two assets: the Debian package built from the tag's source tree, and its signature;
- a `v<version>/` directory on the official website containing `SHA256SUMS.txt` (the SHA-256 of the Debian package and of the source archive), `verify-tag.txt`, and `root-install.txt`; it is never changed or removed after publication;
- recorded automated testing and real-host validation of that exact commit.

Changing the commit, the documentation, or the tag message after validation invalidates the earlier evidence. Published tags are never moved, deleted, or re-signed; a defective release is fixed by a new patch version.

## Release key

The release key is an Ed25519 OpenSSH signing key; its release identity is currently `loha-release-2026`. Three files belong to it, each found in three places:

| | Repository | Official website, `https://loha.zaixian.com/verify/keys/` | Installed on a host |
| --- | --- | --- | --- |
| Public key | `release/keys/loha-release-2026.allowed_signers` | `loha-release-2026.allowed_signers.txt` | same name as in the repository |
| Fingerprint | `release/keys/loha-release-2026.fingerprint` | `loha-release-2026.fingerprint.txt` | same name as in the repository |
| Revocation list | `release/keys/revoked` | `revoked.txt` | `revoked` |

The public-key file holds exactly one line: the release identity and its public key. The current key's fingerprint is `SHA256:9GskQFZpLt3PpeZvvNGvjvuWEY4z2UD/gvj/PkjStGo`. That line is written in documentation hosted on the platform, so it is not independent confirmation in itself; go by the fingerprint the official website publishes. Key files in the repository and on the website are only ever added, never removed, so older releases stay verifiable. **Take one copy from the official website and one from the platform you use; the key is trusted only when the two are byte-for-byte identical.**

**Installed keys.** The Debian package installs these three files in `/usr/share/loha-port-forwarder/keys`; a source install puts them in `/usr/local/share/loha/keys`. The downloader and the tag verification block use them by default, so an upgrade does not need to fetch keys from the network again and every administrator of the same host gets the same result. They are trusted only when root alone controls their path: every level from `/` down is not a symbolic link, is owned by root, and is not writable by group or others; only a sticky directory such as `/tmp` may be passed through. Removing the package removes its keys with it, and a later install is then treated as a first install.

**The verification tools are compared too.** The website also publishes the downloader, `get.txt`, byte for byte the same as [`release/verify/get.txt`](../release/verify/get.txt) on the platform's default branch, and, for each version, the tag verification block, `v<version>/verify-tag.txt`, byte for byte the same as [`release/verify/verify-tag.txt`](../release/verify/verify-tag.txt) in that version's tag, and the privileged install step, `v<version>/root-install.txt`, byte for byte the same as [`release/verify/root-install.txt`](../release/verify/root-install.txt) in that tag. Compare the two copies before running either one; the downloader's entry commands do this for you, while the tag verification block and the privileged install step are yours to compare.

**The private key and signature namespaces.** The private key never leaves a dedicated offline device. Signing a tag does not require moving it: the unsigned tag object is prepared on a networked machine, signed on the offline device in the SSH signature namespace `git`, and assembled into a signed tag with `git mktag`. The Debian package is signed in a different namespace, `loha-release-deb`. Because the namespaces differ, a tag signature cannot be passed off as a package signature, or the other way round.

**A checksum is not authorization.** A checksum on its own only detects accidental changes; it says nothing about who published the release. The website's `SHA256SUMS.txt` is a check added on top of the signature and never a replacement for it. Its value is that it does not depend on the release key: a release signed with a stolen key is not listed there.

The trust files in a development revision may not yet have a production public key or fingerprint enrolled. In that state no tag can become an official release: verification must fail until a valid public key and fingerprint have been published.

## Verify before elevation

To install from source, verify the tag as an ordinary user, in a clone of the public repository, with [`release/verify/verify-tag.txt`](../release/verify/verify-tag.txt); before running it, compare it with the website's `v<version>/verify-tag.txt`. Root then installs with [`release/verify/root-install.txt`](../release/verify/root-install.txt), once it has been found identical to the website's `v<version>/root-install.txt`. The manual walks through both step by step under [Interactive Install](../MANUAL.md#interactive-install).

The block refuses to run as root, reads only local files and the clone, and does not contact the network. You hand it two files saved from the official website: the current revocation list and that version's `SHA256SUMS.txt`. On a first install you also give it a public key and fingerprint that are the same on the website and in the clone. It goes on only when all of the following hold:

1. **The key.** The public-key file is exactly one line, naming the expected release identity and an Ed25519 key; that key's SHA-256 fingerprint equals the fingerprint given; and the identity is listed neither in the revocation list you supply (the website's current `revoked.txt`, or the installed one when you explicitly ask for it) nor in `release/keys/revoked` on `origin/main` of the clone. It reads `origin/main` rather than the tag because an old tag cannot list a key that was revoked after it.
2. **The shape of the tag object.** `refs/tags/vX.Y.Z` is an annotated tag whose object is plain ASCII text and ends with exactly one SSH signature block.
3. **The signature.** `ssh-keygen -Y verify` confirms, for the release identity in the namespace `git` and against a public-key file holding only the key above, that the signature covers every byte before the signature block. This requires OpenSSH 8.1 or newer.
4. **What was signed names this version.** The first three lines of the signed header are, in order, `object` with a full commit ID, `type commit`, and `tag vX.Y.Z`. A validly signed tag for another version therefore cannot stand in for the version you pinned, and the commit is taken from these verified bytes, not from a ref. A repository that uses the SHA-256 object format is refused here.
5. **The archive.** The release tree contains no `.gitattributes` file anywhere (attributes such as `export-subst` would write the names of local refs into the archived files). Only then does `git archive` write that commit out as a tar archive.
6. **The digest.** The archive is kept, and its digest printed, only when its SHA-256 equals the source archive's line in the website's `SHA256SUMS.txt`. That list does not depend on the release key, so a release signed with a stolen key fails here.

**Why not `git verify-tag`.** Git picks its verifier from the signature block itself: a tag signed with OpenPGP or X.509 would be checked against your own GnuPG keyrings instead of the release key, and a NUL byte can hide such a block from text tools. The verification block therefore reads the raw tag object, checks its shape itself, and hands it to `ssh-keygen`. When signature verification fails, do not substitute a checksum or a visual comparison of commit IDs.

**What it guards against, and what it trusts.** It guards against everything that arrives over the network: refs (including replacement refs under `refs/replace/`), tags, objects, and the files in the tree. To that end it works with replacement objects disabled and without reading the system or global Git configuration, so the archived bytes are the same as running `git archive` on that commit with no Git configuration at all. It trusts what is yours: the clone's configuration, hooks, and files under `.git/info/`, and your `PATH` and tools, because whoever can change those can already run code as you. A `.git/info/attributes` file or repository configuration in the clone can still change the archive and so its digest; that only makes the digest differ from the published one, and does not weaken the check.

### Optional: check the source-tree digest

Git identifies commits and trees with SHA-1. The tag message additionally records a SHA-256 digest covering the path, file mode, and content of every tracked file in the release tree, independent of commit history; if the tree contains an entry that is not a file, such as a submodule, the calculation refuses outright. Checking it is optional and does not replace the signature verification above. Every release tree contains the script that computes it, [`scripts/source_tree_sha256.py`](../scripts/source_tree_sha256.py).

After the tag has verified, still as the same ordinary user and with `SOURCE_REPO`, `LOHA_TAG`, and `ARCHIVE_PATH` left by the verification step, extract the verified archive into a private directory and run the digest code from there, not from the working tree:

```bash
CHECK_DIR=$(mktemp -d)
tar -x -C "$CHECK_DIR" -f "$ARCHIVE_PATH"
COMMIT=$(git get-tar-commit-id < "$ARCHIVE_PATH")
GIT_NO_REPLACE_OBJECTS=1 git -C "$SOURCE_REPO" cat-file tag "refs/tags/$LOHA_TAG" | grep '^Source-Tree-SHA256: '
GIT_NO_REPLACE_OBJECTS=1 python3 -I "$CHECK_DIR/scripts/source_tree_sha256.py" "$SOURCE_REPO" "$COMMIT"
rm -r -- "$CHECK_DIR"
```

The two lines must be identical: the first is the digest recorded in the signed tag message, and the second is recomputed from the commit ID carried in the archive. The code that runs here comes from the verified archive, with isolated startup (`-I`), so neither `PYTHON*` settings nor the current directory can supply code; both commands disable replacement objects. Run this as your ordinary user, never as root.

## Install from the verified archive

The supported trust boundary is:

```text
public repository
  -> non-root clone or fetch
  -> non-root tag verification against the installed release key (on a first install, the one that is the same on the website and the platform)
  -> non-root source archive of the verified tag and digest calculation, compared with the website's SHA256SUMS.txt
  -> root-owned private copy, digest rechecked
  -> installation from the root-owned stage
```

Root never clones and never touches bytes that have not been matched to the signature: git has to parse data from the network before it can verify any signature, and that part is left to the ordinary user alone.

Do not run any Git working tree as root, including `./install.sh` in your clone. The working tree stays writable by your account after verification, so the bytes root would execute are not necessarily the ones you verified; the installer also refuses outright when it finds that the install source can be changed by a user other than root. The privileged step, [`release/verify/root-install.txt`](../release/verify/root-install.txt), which [chapter 6](../MANUAL.md#6-install-uninstall-upgrade) of the manual has root run from the text compared with the website's copy rather than from a file your account can change, copies the archive into a root-owned stage, rechecks its SHA-256, extracts it with `umask 022`, runs the installer from the stage with isolated Python startup, and removes the stage when it is done. It refuses to start without a digest that came out of verification. Neither step contacts the network after the clone or fetch.

## The Debian package

Each release on the official platform also carries `loha-port-forwarder_X.Y.Z_all.deb` and its signature, `loha-port-forwarder_X.Y.Z_all.deb.sig`, for Debian 12 and 13 (Proxmox VE 8 and 9 included). The package is built from the tag, and its trust rests on the same release key:

```text
official website and platform: the same downloader
  -> ordinary-user download of the package and its signature from the platform's release page
  -> signature check against the installed release key (or the one that is the same on the website and the platform), namespace loha-release-deb
  -> package name and version check
  -> package SHA-256 check against the website's SHA256SUMS.txt
  -> sudo apt install of the verified file, run by you
```

**How the downloader verifies.** [`release/verify/get.txt`](../release/verify/get.txt) runs as an ordinary user and refuses to run as root; every download goes over HTTPS only and is size-limited (64 MiB for the package, 1 MiB for each other file). In order, it:

1. Checks that the tools it needs are installed.
2. Settles the version: when you do not name one, the latest version on the website and on the platform must be the same. When both name a version but different ones (while a release is being published, for example), it says so, asks you to retry later or name a version, and still stops.
3. Settles the key: if the installed keys include the release identity for this version, it uses that one; otherwise it takes one copy from the website and one from the platform's tag of that version, and the two must agree. It then checks the public-key file and the fingerprint as the tag verification does.
4. Reads the revocation lists: the website's, the one on the platform's default branch, and the installed one if there is one. If any of them lists the identity, it refuses.
5. Verifies the package's signature.
6. Checks with `dpkg-deb -f` that the package name is `loha-port-forwarder` and the version is the one it chose, so a validly signed older package offered as the new version is refused here.
7. Checks the package's SHA-256 against the website's `SHA256SUMS.txt` for that version.

It installs nothing: you run `sudo apt install` on the verified file yourself. Until then the file sits in a directory your account can write to, and a program running as your account could replace it; such a program can usually capture your `sudo` password as well, so this gap is accepted.

**What is in the package.** `scripts/build_deb.py` builds the package from the `git archive` of the signed tag (the same archive the tag verification writes) and reads nothing else. The modules, locale files, release keys, and license in the package are byte-for-byte copies of the files in the tag. The command wrappers and the `loha.service` unit are generated by the tag's own code, the same code the source installer uses. The control file, the file checksums, and the four maintainer scripts under `packaging/deb/` make up the rest of the package; the maintainer scripts run as root during `apt install`, `apt remove`, and `apt purge`, and they are inside what the signature covers.

**Rebuilding.** The same archive, built with the same versions of `dpkg-deb` and the xz library, gives the same bytes; the umask, the clock, and file order do not affect the result. Before signing, the maintainer rebuilds the package from the tag and checks that its SHA-256 equals that of the package tested on real hosts, and does not sign otherwise. You can also rebuild it yourself after verifying the tag: extract the verified archive into a private directory as in the previous section, and run the build script in it as an ordinary user (not as root; the script runs code from the archive):

```text
python3 -I <extracted directory>/scripts/build_deb.py "$ARCHIVE_PATH" <output directory>
```

It needs a Python with the tar data filter (3.11.4 or newer, or a distribution backport) and `dpkg-deb` 1.19.0 or newer. With a different `dpkg-deb` or xz version the bytes may differ, which on its own is no sign of tampering.

## What the tag signature proves

A valid release signature proves that the holder of the corresponding offline private key authorized this tag object, including its name, its message, and the commit it points to, and through that commit the exact source tree. On its own it does not prove that:

- the software is free of vulnerabilities;
- the maintainer is trustworthy;
- the private key was never compromised;
- the `git`, Python interpreter, operating system, and machine you verify and install with are trustworthy.

The recorded real-host validation shows what was actually tested. There is no hosted build attestation. When you install from the tag, what you run is the verified source itself; the Debian package is the only prebuilt artifact, and its correspondence to the tag is confirmed by the rebuild described in the previous section.

## Key rotation and incident handling

**Planned rotation.** A release-key rotation is announced in the repository and on the official website. The last release signed with the old key also carries the new key (in `release/keys/`, and in the package). That release's signature covers the whole tree and the whole package, so it is itself the handover; later releases are signed with the new key. A host that installed that release already has the new key and notices nothing when it upgrades.

**When the host does not have the new key.** If the installed keys lack the identity that signed a version (the handover release was skipped, or the key was replaced in an emergency), the downloader does not switch silently: it takes one copy of the new key from the website and one from the platform's tag of that version, the two must agree, and then it prints the key's identity and fingerprint and stops. After checking the fingerprint against the one the website publishes, rerun it with `--accept-key <fingerprint>`. A release signed with a leaked old key that smuggles in an attacker's key stops at the same point, and that key is not in the website's `keys/`, so the two places disagree.

**A lost or leaked key.** A key that is lost or suspected of being compromised must be revoked: the website's home page and every official platform simultaneously announce the revoked identity, its fingerprint, and the last trusted version and time, and the identity is listed in the website's `keys/revoked.txt` and in the repository's `release/keys/revoked`. A key that any one list names is refused, so when only one place has been changed, the worst outcome is a refused install. The two tools read slightly different lists:

| | The website's list | The platform's list | The installed list |
| --- | --- | --- | --- |
| Downloader | downloads the current one itself | downloads it from the default branch itself | read as well, when present |
| Tag verification block | you save it as a file and hand it over | read from `origin/main` of the clone | replaces the website's only when you explicitly ask for it; it is only as recent as the installed version |

A patch release signed with a new key follows, and its key is checked as on a first install. A stolen key can sign a malicious package without any key change, but the downloader still refuses it: its digest is not in the website's `SHA256SUMS.txt`. Affected tags and releases are not silently replaced.

**A defective release.** When a published release turns out to be defective, LOHA issues a new patch version. The existing tags, signatures, and release notes are kept as audit evidence and are not moved or overwritten.
