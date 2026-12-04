import ast
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from loha.i18n import (
    CatalogManager,
    build_runtime_i18n,
    build_runtime_i18n_for_paths,
    error_text,
    lint_catalogs,
    load_catalog,
    load_catalogs,
    pick_locale,
    render_localized_message,
    resolve_locale_directory,
    runtime_template,
    select_locale_interactive,
    translate_text,
)
from loha import models as loha_models
from loha.exceptions import ERROR_TEXT, RULES_ERROR_TEXT
from loha.steps import STEPS
from loha.models import LocalizedMessage, Paths
from loha.secure_fs import utf8_text


SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "loha"
LOCALE_DIR = Path(__file__).resolve().parents[1] / "locales"


class I18NTests(unittest.TestCase):
    def test_catalogs_load_and_lint(self):
        catalogs = load_catalogs(Path(__file__).resolve().parents[1] / "locales")
        lint_catalogs(catalogs)
        manager = CatalogManager(catalogs)
        self.assertEqual("外部接口", manager.translate("wizard.steps.external_ifs.title", locale="zh_CN"))

    def test_locale_picker_accepts_language_only(self):
        catalogs = load_catalogs(Path(__file__).resolve().parents[1] / "locales")
        self.assertEqual("zh_CN", pick_locale(catalogs, "zh"))

    def test_a_configured_locale_without_a_catalog_falls_back_to_english(self):
        # A loha.conf can name a language whose catalog is not shipped, for example one
        # kept from an older release; LOHA then speaks English instead of failing. The
        # environment asks for Chinese, so English can only come from the configured value.
        paths = Paths(etc_dir=Path(self.enterContext(tempfile.TemporaryDirectory())))
        paths.loha_conf.write_text('LOCALE="de_DE"\n', encoding="utf-8")
        with patch.dict(os.environ, {"LOHA_LANG": "zh_CN"}, clear=True):
            self.assertEqual("zh_CN", build_runtime_i18n_for_paths(Paths(etc_dir=paths.etc_dir / "absent")).locale)
            self.assertEqual("en_US", build_runtime_i18n_for_paths(paths).locale)

    def test_interactive_locale_selection_accepts_enter_for_recommended(self):
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales", requested_locale="en_US")
        selected = select_locale_interactive(runtime, recommended_locale="zh_CN", input_func=lambda _prompt: "")
        self.assertEqual("zh_CN", selected)

    def test_interactive_locale_selection_lists_display_names(self):
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales", requested_locale="en_US")
        output = []
        zh_index = runtime.available_locales.index("zh_CN") + 1
        selected = select_locale_interactive(
            runtime,
            recommended_locale="zh_CN",
            input_func=lambda _prompt: str(zh_index),
            output_func=output.append,
        )
        self.assertEqual("zh_CN", selected)
        self.assertTrue(any("zh_CN - 简体中文" in line for line in output))

    def test_interactive_locale_selection_retries_invalid_numeric_choice(self):
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales", requested_locale="en_US")
        output = []
        zh_index = runtime.available_locales.index("zh_CN") + 1
        answers = iter(["9", "\u00b2", "\u0661", str(zh_index)])
        selected = select_locale_interactive(
            runtime,
            recommended_locale="zh_CN",
            input_func=lambda _prompt: next(answers),
            output_func=output.append,
        )
        self.assertEqual("zh_CN", selected)
        self.assertEqual(3, sum("Invalid choice." in line for line in output))

    def test_catalog_display_name_uses_known_locale_fallback_when_name_is_missing(self):
        temp_dir = Path(tempfile.mkdtemp())
        locale_path = temp_dir / "zh_CN.toml"
        locale_path.write_text(
            '[meta]\n'
            'locale = "zh_CN"\n'
            'fallback = "en_US"\n'
            '\n'
            '[messages.common]\n'
            'invalid_choice = "无效选项。"\n',
            encoding="utf-8",
        )
        catalog = load_catalog(locale_path)
        self.assertEqual("简体中文", catalog.display_name)

    def test_resolve_locale_directory_prefers_repo_locales_over_installed_locales(self):
        temp_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, temp_dir, ignore_errors=True)
        repo_root = temp_dir / "repo"
        repo_locales = repo_root / "locales"
        repo_locales.mkdir(parents=True)
        paths = Paths(prefix=temp_dir / "installed")
        paths.locale_dir.mkdir(parents=True)
        with patch("loha.i18n.REPO_ROOT", repo_root):
            self.assertEqual(repo_locales, resolve_locale_directory(paths))

    def test_outside_a_source_tree_the_catalogs_are_the_layouts_own(self):
        # A management command refusing a non-root user has no layout yet; it
        # reads the catalogs of the layout the running program belongs to.
        package_parent = Path(loha_models.__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as temporary, patch("loha.i18n.REPO_ROOT", Path(temporary)):
            self.assertEqual(Path("/usr/local/share/loha/locales"), resolve_locale_directory())
            with patch("loha.models.PACKAGE_ROOT", package_parent):
                self.assertEqual(Path("/usr/share/loha/locales"), resolve_locale_directory())
            # A given layout's catalogs are used even when they are missing; the
            # caller reports that rather than reading another install's catalogs.
            paths = Paths(prefix=Path(temporary) / "installed")
            with patch("loha.models.PACKAGE_ROOT", package_parent):
                self.assertEqual(paths.locale_dir, resolve_locale_directory(paths))

    def test_shared_render_helpers_use_runtime_templates(self):
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales", requested_locale="zh_CN")
        message = LocalizedMessage(
            "runtime_binding.notice.external_auto_materialized",
            "EXTERNAL_IFS=auto was resolved to {value} before saving; loha.conf will store that resolved value.",
            values={"value": "eth0"},
        )
        self.assertIn("已在保存前解析为 eth0", render_localized_message(message, runtime))
        self.assertEqual("外部接口", runtime_template(runtime, "wizard.steps.external_ifs.title", "fallback"))
        self.assertEqual("Canonical Values", translate_text(None, "unused", "Canonical Values"))

    def test_translated_templates_replace_runtime_values(self):
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales", requested_locale="zh_CN")
        rendered = translate_text(
            lambda key, default: runtime_template(runtime, key, default),
            "system_feature.rpfilter.runtime.match_unmanaged",
            "fallback {current} {scope}",
            current="loose_scoped",
            scope="eth0=2",
        )
        self.assertIn("loose_scoped", rendered)
        self.assertIn("eth0=2", rendered)
        self.assertNotIn("{current}", rendered)
        self.assertNotIn("{scope}", rendered)

    def test_a_file_that_is_not_utf8_is_named_in_each_language(self):
        locales = Path(__file__).resolve().parents[1] / "locales"
        with self.assertRaises(UnicodeDecodeError) as caught:
            utf8_text(Path("/etc/loha/loha.conf"), b'LOCALE="\xff"\n')
        expected = {
            "en_US": "/etc/loha/loha.conf is not UTF-8 text: the byte 0xff at offset 8 cannot be decoded",
            "zh_CN": "/etc/loha/loha.conf 不是 UTF-8 文本：字节 0xff（偏移 8）无法解码",
        }
        for locale, text in expected.items():
            with self.subTest(locale=locale):
                self.assertEqual(text, error_text(build_runtime_i18n(locales, requested_locale=locale), caught.exception))
        self.assertEqual(expected["en_US"], str(caught.exception))


    def test_the_command_line_names_an_unmarked_file_in_each_language(self):
        from loha.cli_protocol import _localized_exception_message
        from loha.exceptions import UnmarkedFileError

        locales = Path(__file__).resolve().parents[1] / "locales"
        path = Path("/etc/sysctl.d/90-loha-conntrack.conf")
        expected = {
            ("replace", "en_US"): f"refusing to replace {path}: it lacks the line that marks the files LOHA writes",
            ("replace", "zh_CN"): f"拒绝替换 {path}：它没有标记 LOHA 所写文件的那一行",
            ("remove", "en_US"): f"refusing to remove {path}: it lacks the line that marks the files LOHA writes",
            ("remove", "zh_CN"): f"拒绝删除 {path}：它没有标记 LOHA 所写文件的那一行",
        }
        for (action, locale), text in expected.items():
            with self.subTest(action=action, locale=locale):
                runtime = build_runtime_i18n(locales, requested_locale=locale)
                self.assertTrue(_localized_exception_message(runtime, UnmarkedFileError(path, action)).startswith(text))

# Keyword pairs that give a catalog key and the English text used when the catalog lacks it.
_KEYWORD_PAIRS = (
    ("hint_key", "hint_default"),
    ("detail_key", "detail_default"),
    ("title_key", "title_default"),
    ("description_key", "description_default"),
    ("prompt_key", "prompt_default"),
)


def _source_defaults(messages):
    """(place, key, default) for each literal catalog key in src/loha written next to its literal English text.

    That is a key followed by a string among the positional arguments of a call or the items of a tuple or a
    list, and the keyword pairs above. Keys built at run time are left to the tests of their own messages.
    """
    found = []
    for path in sorted(SRC_DIR.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call):
                sequences = [node.args]
                keywords = {keyword.arg: keyword.value for keyword in node.keywords}
                pairs = [(keywords.get(key), keywords.get(default)) for key, default in _KEYWORD_PAIRS]
            elif isinstance(node, (ast.Tuple, ast.List)):
                sequences, pairs = [node.elts], []
            else:
                continue
            pairs += [pair for items in sequences for pair in zip(items, items[1:])]
            for key, default in pairs:
                if all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in (key, default)):
                    if key.value in messages:
                        found.append((f"{path.name}:{key.lineno}", key.value, default.value))
    return found


class EnglishDefaultTests(unittest.TestCase):
    """The English text in the code is what en_US.toml says, so no reader sees one wording or the other by chance.

    The code's text is shown where no catalog is loaded, and in the golden files of the tests.
    """

    def setUp(self):
        self.messages = load_catalog(LOCALE_DIR / "en_US.toml").messages

    def test_literal_defaults_in_the_source_match_the_catalog(self):
        found = _source_defaults(self.messages)
        # The scan reaches the common forms: a runtime_translate call and a doctor result's hint.
        keys = {key for _place, key, _default in found}
        self.assertIn("setup.completed", keys)
        self.assertIn("doctor.hint.hairpin_exclude_uncovered", keys)
        mismatched = [(place, key, default, self.messages[key])
                      for place, key, default in found if default != self.messages[key]]
        self.assertEqual([], mismatched)

    def test_wizard_steps_match_the_catalog(self):
        for step_id, step in STEPS.items():
            texts = {f"wizard.steps.{step_id}.title": step.title, f"wizard.steps.{step_id}.description": step.description}
            texts.update(
                (f"wizard.steps.{step_id}.options.{option.value.replace('-', '_')}", option.label)
                for option in step.options
            )
            for key, text in texts.items():
                with self.subTest(key=key):
                    self.assertEqual(text, self.messages.get(key, text))

    def test_every_coded_error_is_in_the_catalog_with_the_same_text(self):
        for prefix, table in (("rules.error", RULES_ERROR_TEXT), ("error", ERROR_TEXT)):
            for code, text in table.items():
                with self.subTest(code=code):
                    self.assertEqual(text, self.messages.get(f"{prefix}.{code}"))


if __name__ == "__main__":
    unittest.main()
