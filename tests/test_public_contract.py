import os
import re
import subprocess
import tempfile
import tomllib
import unicodedata
import unittest
from pathlib import Path
from urllib.parse import unquote

from loha.constants import DEFAULT_CONFIG_VALUES
from loha.update import GITHUB_REPOSITORY, UPDATE_RESPONSE_MAX_BYTES
from loha.version import __version__

# The official website's verification directory, the second channel every release is checked against.
OFFICIAL_SITE = "https://loha.zaixian.com/verify/"
# The introduction film on the website's home page. Each README shows the film's cover in its own language and links
# to that language's home page. The cover is a picture in this repository: opening a README, on any forge or in a
# local preview, must not fetch anything from the website, and the picture is fixed by the signed commit like the
# text around it. The link is the only address in the public docs that names the website outside its verification
# directory: an address there must never be mistaken for a place to get a release from.
FILM_LINKS = {
    "README.md": ("docs/images/film-cover.png", "https://loha.zaixian.com/#film"),
    "README_zh_CN.md": ("docs/images/film-cover_zh_CN.png", "https://loha.zaixian.com/zh-cn/#film"),
}
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
# The marker the docs carried before the website's address was known.
OFFICIAL_SITE_PENDING = "OFFICIAL-SITE-URL-PENDING"
# The entry commands for GitHub: fetch the downloader from both places and run it only when the copies match.
# `cmp` rather than comparing two digests: a missing file or a failed sha256sum gives two empty digests, which are
# equal. `cmp` exits 0 only for two readable, identical files, and without -s it still reports an unreadable one.
# When they differ the line says so and fails with `false` rather than `exit`, which would close the shell the
# commands were pasted into.
# What the entry commands print when they refuse to run the downloader.
GITHUB_ENTRY_REFUSAL = "ERROR: site.txt and repo.txt differ or cannot be compared; run neither, and try again later"
GITHUB_ENTRY = (
    f"curl -fsSL --proto '=https' {OFFICIAL_SITE}get.txt -o site.txt\n"
    "curl -fsSL --proto '=https' https://raw.githubusercontent.com/zaixiancom/loha-port-forwarder/main/release/verify/get.txt"
    " -o repo.txt\n"
    'if cmp site.txt repo.txt >/dev/null; then sh site.txt --platform github;'
    f' else echo "{GITHUB_ENTRY_REFUSAL}" >&2; false; fi\n'
)

HEADING_RE = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$")
EXPLICIT_ANCHOR_RE = re.compile(r"<a\s[^>]*?\b(?:id|name)\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)

# Where the packaging scripts, the installer and the message catalogs send the reader to the manual: a fragment of the
# line that does so, and the section of each manual that has to say what the line promises (English, Chinese anchor).
MANUAL_REFERENCES = (
    ("packaging/deb/preinst", "the manual describes, then install",
     "switching-between-the-debian-package-and-a-source-install", "在-debian-包与源码安装之间切换"),
    ("packaging/deb/prerm", "run the removal again; the manual describes",
     "upgrade-and-remove-the-debian-package", "升级与删除-debian-包"),
    ("packaging/deb/postrm", "/etc/.loha-locks, as the manual describes", "uninstall", "卸载"),
    ("src/loha/install.py", "privileged install step in the manual", "stage-2-privileged-install", "第二段提权安装"),
    ("src/loha/install.py", "as described in the manual", "uninstall", "卸载"),
    *((catalog, key, english, chinese)
      for catalog in ("locales/en_US.toml", "locales/zh_CN.toml")
      for key, english, chinese in (
          ("sources_unsafe = ", "stage-2-privileged-install", "第二段提权安装"),
          ("incomplete_without_installer = ", "uninstall", "卸载"),
          ("stop_protection_removed = ", "host-firewall-fallback-when-loha-is-stopped", "停止-loha-后由主机防火墙兜底"),
          ("ipv6_exposed = ", "protecting-forwarded-ipv6-with-the-host-firewall", "用主机防火墙保护转发的-ipv6"),
          ("bridge_strict = ", "strict-mode", "严格模式"),
          ("bridge_fallback = ", "host-firewall-fallback-when-loha-is-stopped", "停止-loha-后由主机防火墙兜底"),
      )),
)
# Lines that use the word "manual" for something done by hand rather than for the manual.
NOT_MANUAL_REFERENCES = (
    ("src/loha/install.py", "only a release archive or a manual"),
    ("locales/en_US.toml", "if manual recovery is needed"),
)
# "manual" as a word but not as a catalog key such as `manual = "..."`, or the Chinese word for the manual.
MANUAL_WORD_RE = re.compile(r"\bmanual\b(?!\s*=)|手册", re.IGNORECASE)


def film_cover_problems(text: str, cover: str, page: str, repo_root: Path) -> list[str]:
    """What is wrong with the way a README shows the film: one local cover picture, linked to the film's page."""
    problems = []
    images = re.findall(r"!\[[^\]]*\]\(([^)\s]+)\)", text)
    problems += [f"image loaded from another host: {target}" for target in images if "://" in target]
    linked = re.findall(r"\[!\[[^\]]+\]\(([^)\s]+)\)\]\(([^)\s]+)\)", text)
    if linked != [(f"./{cover}", page)]:
        problems.append(f"expected one image, ./{cover}, linked to {page}; found {linked}")
    picture = repo_root / cover
    if not picture.is_file() or picture.is_symlink():
        problems.append(f"{cover} is not a file in the repository")
    elif not picture.read_bytes().startswith(PNG_SIGNATURE):
        problems.append(f"{cover} is not a PNG picture")
    return problems


def heading_slug(heading: str) -> str:
    """Return the anchor GitHub renders for a Markdown heading's text."""
    # The anchor comes from the rendered text: link targets, inline markup and HTML tags do not appear in it.
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>]+>", "", text).lower()
    # GitHub keeps letters, digits and marks in any script, plus "-" and "_"; every space becomes "-" on its own.
    kept = "".join(c for c in text if c in "-_ " or unicodedata.category(c)[0] in "LNM")
    return kept.replace(" ", "-")


def markdown_headings(text: str) -> list[tuple[int, str]]:
    """Return the level and text of each Markdown heading outside code blocks, in document order."""
    headings: list[tuple[int, str]] = []
    fence = ""
    for line in text.splitlines():
        stripped = line.lstrip()
        if fence:
            if stripped.startswith(fence) and not stripped[len(fence):].strip():
                fence = ""
            continue
        opening = re.match(r"(`{3,}|~{3,})", stripped)
        if opening:
            fence = opening.group(1)
            continue
        match = HEADING_RE.match(line)
        if match:
            headings.append((len(match.group(1)), match.group(2)))
    return headings


def markdown_anchors(text: str) -> set[str]:
    """Return every anchor a Markdown document defines: its headings outside code blocks and explicit <a> ids."""
    anchors = set(EXPLICIT_ANCHOR_RE.findall(text))
    seen: dict[str, int] = {}
    for _, heading in markdown_headings(text):
        slug = heading_slug(heading)
        # Repeated headings get -1, -2, ... in document order.
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(f"{slug}-{count}" if count else slug)
    return anchors


class PublicContractTests(unittest.TestCase):
    def setUp(self):
        self.repo_root = Path(__file__).resolve().parents[1]
        # The downloader names the official website too, and is published like the docs.
        self.public_docs = (tuple(self.repo_root.glob("*.md")) + tuple((self.repo_root / "docs").glob("*.md"))
                            + (self.repo_root / "release/verify/get.txt",))

    def test_all_public_version_sources_match_pyproject(self):
        # pyproject.toml is the single version to edit; release validation also
        # cross-checks it against version.py, so both stay static.
        version = tomllib.loads((self.repo_root / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertEqual(version, __version__)
        text = (self.repo_root / "release/verify/verify-tag.txt").read_text(encoding="utf-8")
        self.assertEqual([version], re.findall(r"LOHA_VERSION=(\S+)", text))
        # The downloader takes the latest version from this file and the official website's copy of it.
        self.assertEqual(f"{version}\n", (self.repo_root / "release/verify/latest").read_text(encoding="utf-8"))

    def test_the_package_declares_no_commands_for_pip_to_install(self):
        # LOHA is installed from a verified release, which writes its own wrappers; a pip-installed
        # entry point would run outside that layout and fail.
        project = tomllib.loads((self.repo_root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertNotIn("scripts", project)
        self.assertNotIn("gui-scripts", project)
        self.assertNotIn("entry-points", project)

    def test_public_docs_and_downloader_name_the_official_site(self):
        for path in self.public_docs:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(OFFICIAL_SITE_PENDING, text, path.name)
            # The website serves the release files only under its verification directory; the downloader names the
            # directory itself without the trailing slash.
            film_page = FILM_LINKS.get(path.name, (None, None))[1]
            addresses = re.findall(r"https?://loha\.zaixian\.com[^\s`'\")]*", text)
            for address in addresses:
                if address != film_page:
                    self.assertTrue(f"{address}/".startswith(OFFICIAL_SITE), f"{path.name}: {address}")
            if film_page:
                self.assertEqual(1, addresses.count(film_page), f"{path.name}: {film_page}")
        downloader = (self.repo_root / "release/verify/get.txt").read_text(encoding="utf-8")
        self.assertEqual([f"SITE={OFFICIAL_SITE.removesuffix('/')}"], re.findall(r"^SITE=.*$", downloader, re.MULTILINE))

    def test_readmes_show_the_film_cover_from_this_repository(self):
        for name, (cover, page) in FILM_LINKS.items():
            text = (self.repo_root / name).read_text(encoding="utf-8")
            self.assertEqual([], film_cover_problems(text, cover, page, self.repo_root), name)
        # Nothing but the covers the READMEs show is kept there.
        self.assertEqual(sorted(cover for cover, _page in FILM_LINKS.values()),
                         sorted(path.relative_to(self.repo_root).as_posix()
                                for path in (self.repo_root / "docs/images").iterdir()))

    def test_film_cover_problems_are_detected(self):
        cover, page = FILM_LINKS["README.md"]
        good = f"[![The film](./{cover})]({page})\n"
        remote = "https://loha.zaixian.com/film/cover-en.png"
        for case, text, picture, expected in (
            ("as written", good, cover, []),
            ("remote picture", good.replace(f"./{cover}", remote), cover,
             [f"image loaded from another host: {remote}",
              f"expected one image, ./{cover}, linked to {page}; found [('{remote}', '{page}')]"]),
            ("another remote picture beside it", good + "![Badge](https://example.com/badge.svg)\n", cover,
             ["image loaded from another host: https://example.com/badge.svg"]),
            ("links elsewhere", good.replace(page, "https://example.com/"), cover,
             [f"expected one image, ./{cover}, linked to {page}; found [('./{cover}', 'https://example.com/')]"]),
            ("no picture", "Watch the film.\n", cover, [f"expected one image, ./{cover}, linked to {page}; found []"]),
            ("picture not in the repository", good.replace(cover, "docs/images/missing.png"), "docs/images/missing.png",
             ["docs/images/missing.png is not a file in the repository"]),
            ("not a picture", good.replace(cover, "README.md"), "README.md", ["README.md is not a PNG picture"]),
        ):
            with self.subTest(case):
                self.assertEqual(expected, film_cover_problems(text, picture, page, self.repo_root))

    def test_readmes_and_manuals_give_the_same_entry_commands(self):
        for relative in ("README.md", "README_zh_CN.md", "MANUAL.md", "MANUAL_zh_CN.md"):
            text = (self.repo_root / relative).read_text(encoding="utf-8")
            self.assertIn(f"```bash\n{GITHUB_ENTRY}```\n", text, relative)

    def test_entry_command_runs_the_downloader_only_when_the_copies_match(self):
        # The status printed after the line shows both that the shell carried on and what the line returned.
        compare_and_run = GITHUB_ENTRY.splitlines()[2] + '; echo "status $?"'
        # A stand-in downloader that reports its arguments and exits with a status of its own, so the test can tell
        # that the line passes on the downloader's status rather than one of its own.
        stand_in = 'echo "ran: $*"; exit 7\n'
        refused = f"{GITHUB_ENTRY_REFUSAL}\n"
        for case, site_copy, repo_copy, failing_cmp, stdout, stderr in (
            ("identical", stand_in, stand_in, False, "ran: --platform github\nstatus 7\n", ""),
            ("different", stand_in, stand_in + "# changed\n", False, "status 1\n", refused),
            # Identical copies, so only the failure of the comparison itself can refuse them.
            ("cmp fails", stand_in, stand_in, True, "status 1\n", refused),
            ("no repo.txt", stand_in, None, False, "status 1\n",
             "cmp: repo.txt: No such file or directory\n" + refused),
            ("neither file", None, None, False, "status 1\n", "cmp: site.txt: No such file or directory\n" + refused),
        ):
            with self.subTest(case), tempfile.TemporaryDirectory() as work:
                for name, text in (("site.txt", site_copy), ("repo.txt", repo_copy)):
                    if text is not None:
                        Path(work, name).write_text(text, encoding="utf-8")
                # LC_ALL=C keeps cmp's own messages in English.
                env = {**os.environ, "LC_ALL": "C"}
                if failing_cmp:
                    bin_dir = Path(work, "bin")
                    bin_dir.mkdir()
                    (bin_dir / "cmp").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                    (bin_dir / "cmp").chmod(0o700)
                    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
                result = subprocess.run(["sh", "-c", compare_and_run], cwd=work, capture_output=True, text=True,
                                        check=False, env=env)
                self.assertEqual((stdout, stderr), (result.stdout, result.stderr))

    def test_release_key_section_names_the_official_site(self):
        # The release key is trusted only where the platform's copy matches the website's, so its section must say
        # where the website's copy is.
        for relative, heading in (("docs/release-trust.md", "## Release key"), ("docs/release-trust_zh_CN.md", "## 发布密钥")):
            section = (self.repo_root / relative).read_text(encoding="utf-8").split(heading + "\n", 1)[1].split("\n## ", 1)[0]
            self.assertIn(OFFICIAL_SITE, section, relative)

    def test_release_tree_has_no_gitattributes(self):
        # The release verifier refuses a tree with .gitattributes: export-subst would write local ref names,
        # which arrive from the network, into the archived files.
        found = [path for path in self.repo_root.rglob(".gitattributes") if ".git" not in path.relative_to(self.repo_root).parts]
        self.assertEqual([], found)

    def test_every_module_is_type_checked_strictly(self):
        # Any further key (disable_error_code, follow_imports, ignore_errors, overrides, ...), narrowing files, or
        # dropping a check or a strict flag would silently shrink what CI type-checks, so each has to edit this test.
        mypy = tomllib.loads((self.repo_root / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["mypy"]
        strict_flags = {
            "disallow_any_generics", "disallow_subclassing_any", "disallow_untyped_calls", "disallow_untyped_defs",
            "disallow_incomplete_defs", "disallow_untyped_decorators", "warn_return_any", "no_implicit_reexport",
        }
        # mypy's strict set, for every module and with no exemption.
        self.assertEqual({
            "python_version": "3.11", "files": ["src/loha", "scripts/*.py"], "check_untyped_defs": True, "strict_equality": True,
            "warn_redundant_casts": True, "warn_unused_ignores": True, "warn_unused_configs": True,
            "extra_checks": True, **dict.fromkeys(strict_flags, True),
        }, mypy)
        # A module can also change these settings for itself with a "# mypy:" comment, mypy's inline
        # configuration; no module may.
        inline = [
            f"{path.relative_to(self.repo_root)}:{number}"
            for path in sorted([*(self.repo_root / "src" / "loha").rglob("*.py"), *(self.repo_root / "scripts").glob("*.py")])
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
            if re.match(r"\s*#\s*mypy\s*:", line)
        ]
        self.assertEqual([], inline)

    def test_type_check_reads_only_pyproject(self):
        # Without --config-file, mypy takes the first of mypy.ini, .mypy.ini, pyproject.toml and setup.cfg in the
        # working directory that has a mypy section (CONFIG_NAMES then SHARED_CONFIG_NAMES in mypy 2.4.0's
        # defaults.py), so a root mypy.ini would replace the settings above. CI names the file, and no other one may
        # exist for a local run to pick up instead.
        for name in ("mypy.ini", ".mypy.ini", "setup.cfg"):
            self.assertFalse((self.repo_root / name).exists(), name)
        # Every line that mentions mypy counts as a call, whatever the step looks like (python -m mypy, a line inside
        # a "run: |" block), except a pip install line. There must be exactly one, and it must name pyproject.toml
        # and no other configuration file.
        ci = (self.repo_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        calls = [line for line in ci.splitlines() if re.search(r"\bmypy\b", line) and "pip install" not in line]
        self.assertEqual(1, len(calls), calls)
        self.assertEqual(["pyproject.toml"], re.findall(r"--config-file[ =](\S+)", calls[0]))

    def test_documented_clone_url_is_the_repository_update_check_reads(self):
        expected = f"https://github.com/{GITHUB_REPOSITORY}.git"
        for relative in ("MANUAL.md", "MANUAL_zh_CN.md", "CONTRIBUTING.md"):
            text = (self.repo_root / relative).read_text(encoding="utf-8")
            urls = re.findall(r"https://github\.com/[^\s`'\")]+\.git", text)
            self.assertTrue(urls, relative)
            self.assertEqual({expected}, set(urls), relative)

    def test_documented_update_check_default_and_size_limit_match_the_code(self):
        default = DEFAULT_CONFIG_VALUES["ENABLE_UPDATE_CHECK"]
        limit = f"{UPDATE_RESPONSE_MAX_BYTES // 1024} KiB"
        for relative in ("MANUAL.md", "MANUAL_zh_CN.md"):
            text = (self.repo_root / relative).read_text(encoding="utf-8")
            self.assertEqual([default], re.findall(r'ENABLE_UPDATE_CHECK="(\w+)"', text), relative)
            self.assertIn(limit, text, relative)
            self.assertIn("sudo loha update auto enable", text, relative)

    def test_removed_and_unsafe_public_surfaces_do_not_reappear(self):
        forbidden = (
            r"CONNTRACK_PEAK",
            r"CONNTRACK_MEMORY_PERCENT",
            r"conntrack\s+`?auto`?",
            r"update\s+apply",
            r"installer\.sh",
            r"releases/latest/download",
            r"(?:curl|wget)[^\n|]*\|\s*sudo",
            r"\bAUTH_MODE\b",
            r"\bDNAT_MARK\b",
            r"\bDNAT_LABEL\b",
            # The configuration directory is fixed at /etc/loha; relocating it
            # is not a user option.
            r"--etc-dir",
            r"custom configuration director",
            r"自定义配置目录",
        )
        for path in self.public_docs:
            text = path.read_text(encoding="utf-8")
            for pattern in forbidden:
                self.assertIsNone(re.search(pattern, text, re.IGNORECASE), f"{path.name}: {pattern}")

    def test_public_docs_describe_authorization_by_behavior(self):
        # Users read what LOHA allows, not the internal term.
        for path in self.public_docs:
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\btuple\b", text, re.IGNORECASE), path.name)

    def test_runtime_baseline_is_explicit(self):
        english = (self.repo_root / "README.md").read_text(encoding="utf-8")
        chinese = (self.repo_root / "README_zh_CN.md").read_text(encoding="utf-8")
        # The lowest verified versions.
        baseline = ("Linux kernel 6.1+", "systemd` 252+", "Python` 3.11+", "nftables` 1.0.6+")
        for needle in (*baseline, "nftables` version with direct code-level benefit: 1.0.7+"):
            self.assertIn(needle, english)
        for needle in (*baseline, "nftables` 1.0.7+"):
            self.assertIn(needle, chinese)

    def test_bilingual_public_command_and_placeholder_contracts_stay_aligned(self):
        english_manual = (self.repo_root / "MANUAL.md").read_text(encoding="utf-8")
        chinese_manual = (self.repo_root / "MANUAL_zh_CN.md").read_text(encoding="utf-8")
        for literal in (
            "sudo loha port add tcp 5001-5100 WEB",
            "sudo loha start",
            "sudo loha stop",
            "sudo loha reload",
        ):
            self.assertIn(literal, english_manual, literal)
            self.assertIn(literal, chinese_manual, literal)
        self.assertNotIn("```bash\nuse the verified wheel command", english_manual)
        self.assertNotIn("```bash\n使用已验证 wheel 命令", chinese_manual)

        english_trust = (self.repo_root / "docs/release-trust.md").read_text(encoding="utf-8")
        chinese_trust = (self.repo_root / "docs/release-trust_zh_CN.md").read_text(encoding="utf-8")
        for literal in (
            "git verify-tag",
            "Source-Tree-SHA256: ",
            "scripts/source_tree_sha256.py",
        ):
            self.assertIn(literal, english_trust, literal)
            self.assertIn(literal, chinese_trust, literal)

    def test_both_manuals_show_the_same_host_firewall_tables(self):
        # The kernel tests load the English manual's tables as written; the Chinese manual must show the same text.
        def code_block(relative, heading):
            text = (self.repo_root / relative).read_text(encoding="utf-8")
            section = text.partition(f"\n### {heading}\n")[2].partition("\n### ")[0]
            return section.split("\n```\n")[1:2]

        for english, chinese in (
            ("Host Firewall Fallback When LOHA Is Stopped", "停止 LOHA 后由主机防火墙兜底"),
            ("Protecting Forwarded IPv6 With the Host Firewall", "用主机防火墙保护转发的 IPv6"),
        ):
            block = code_block("MANUAL.md", english)
            self.assertTrue(block, english)
            self.assertEqual(block, code_block("MANUAL_zh_CN.md", chinese), english)

    def test_internal_validation_records_are_not_public(self):
        internal_names = (
            "validated-environments.md",
            "validated-environments_zh_CN.md",
        )
        for name in internal_names:
            self.assertFalse((self.repo_root / "docs" / name).exists())
            for path in self.public_docs:
                self.assertNotIn(name, path.read_text(encoding="utf-8"), path.name)

    def test_heading_anchors_follow_github_slugs(self):
        # Real headings pin the rule: non-ASCII letters, a leading number, inline code and punctuation.
        for relative, heading, anchor in (
            ("MANUAL_zh_CN.md", "## 5 运行要求与当前边界", "5-运行要求与当前边界"),
            ("MANUAL.md", "## 5 Runtime Requirements and Current Boundary", "5-runtime-requirements-and-current-boundary"),
            ("docs/nft-renderer-architecture.md", "### 1. `full_ruleset`", "1-full_ruleset"),
            ("docs/translation-baseline.md", "## Locale-Specific Rules: `zh_CN`", "locale-specific-rules-zh_cn"),
        ):
            text = (self.repo_root / relative).read_text(encoding="utf-8")
            self.assertIn(f"\n{heading}\n", text, relative)
            self.assertIn(anchor, markdown_anchors(text), relative)
        self.assertEqual(
            {"intro", "intro-1", "intro-2", "kept"},
            markdown_anchors("# Intro\n## Intro\n```sh\n# not a heading\n```\n### Intro ##\n<a id=\"kept\"></a>\n"),
        )

    def test_all_local_markdown_links_resolve(self):
        link_re = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
        anchors: dict[Path, set[str]] = {}

        def anchors_of(path: Path) -> set[str]:
            if path not in anchors:
                anchors[path] = markdown_anchors(path.read_text(encoding="utf-8"))
            return anchors[path]

        failures = []
        # A symlink is a local checkout's own file (such as an ignored local link), not a published doc.
        for document in (path for path in self.public_docs if not path.is_symlink()):
            for raw_target in link_re.findall(document.read_text(encoding="utf-8")):
                target = raw_target.strip().split()[0].strip("<>")
                if not target or target.startswith(("https://", "http://", "mailto:")):
                    continue
                relative_path, _, fragment = (unquote(part) for part in target.partition("#"))
                linked = (document.parent / relative_path).resolve() if relative_path else document
                if not linked.exists():
                    failures.append(f"{document.relative_to(self.repo_root)} -> {target}")
                elif fragment and linked.suffix == ".md" and fragment not in anchors_of(linked):
                    failures.append(f"{document.relative_to(self.repo_root)} -> {target}: no such heading")
        self.assertEqual([], failures)

    def test_chinese_docs_keep_the_english_heading_structure(self):
        # English is the source: each translation must have the same headings at the same levels, in the same order.
        english_docs = [self.repo_root / "MANUAL.md", self.repo_root / "README.md",
                        *sorted(path for path in (self.repo_root / "docs").glob("*.md") if not path.stem.endswith("_zh_CN"))]
        pairs = [(english, english.with_name(f"{english.stem}_zh_CN.md")) for english in english_docs]
        pairs = [(english, chinese) for english, chinese in pairs if chinese.exists()]
        self.assertIn(self.repo_root / "MANUAL.md", [english for english, _ in pairs])
        self.assertIn(self.repo_root / "README.md", [english for english, _ in pairs])
        for english, chinese in pairs:
            english_headings = markdown_headings(english.read_text(encoding="utf-8"))
            chinese_headings = markdown_headings(chinese.read_text(encoding="utf-8"))
            for index, (expected, actual) in enumerate(zip(english_headings, chinese_headings)):
                self.assertEqual(expected[0], actual[0], f"{chinese.name}: heading {index + 1} {actual[1]!r} "
                                 f"should be level {expected[0]} like {expected[1]!r}")
            self.assertEqual(len(english_headings), len(chinese_headings), chinese.name)

    def test_every_manual_reference_names_a_section_in_both_manuals(self):
        scanned = [*sorted((self.repo_root / "packaging/deb").iterdir()), self.repo_root / "src/loha/install.py",
                   self.repo_root / "locales/en_US.toml", self.repo_root / "locales/zh_CN.toml"]
        unregistered = []
        used = set()
        for path in scanned:
            relative = path.relative_to(self.repo_root).as_posix()
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if not MANUAL_WORD_RE.search(line):
                    continue
                if any(file == relative and fragment in line for file, fragment in NOT_MANUAL_REFERENCES):
                    continue
                matches = [entry for entry in MANUAL_REFERENCES if entry[0] == relative and entry[1] in line]
                if len(matches) != 1:
                    unregistered.append(f"{relative}:{number}: {line.strip()}")
                used.update(matches)
        # A new reference to the manual has to name its section here, and a stale entry has to go.
        self.assertEqual([], unregistered)
        self.assertEqual(set(MANUAL_REFERENCES), used)
        english_anchors = markdown_anchors((self.repo_root / "MANUAL.md").read_text(encoding="utf-8"))
        chinese_anchors = markdown_anchors((self.repo_root / "MANUAL_zh_CN.md").read_text(encoding="utf-8"))
        missing = [f"{file}: {fragment!r} -> {manual}#{anchor}"
                   for file, fragment, english, chinese in MANUAL_REFERENCES
                   for manual, anchor, anchors in (("MANUAL.md", english, english_anchors),
                                                   ("MANUAL_zh_CN.md", chinese, chinese_anchors))
                   if anchor not in anchors]
        self.assertEqual([], missing)


if __name__ == "__main__":
    unittest.main()
