import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from loha.cli_history_commands import cmd_config_history, cmd_config_rollback
from loha.cli_state import system_adapter_for_commands
from loha.config import normalize_mapping, recommended_config, render_canonical_text
from loha.doctor import run_doctor, summarize_doctor_results
from loha.i18n import build_runtime_i18n
from loha.install import (
    _deploy_install_files,
    _resolve_install_sources,
    cmd_uninstall,
)
from loha.setup import (
    _start_service,
    _write_tuning_files,
    detect_upstream_firewall_target,
)
from loha.setup_prompts import (
    _probe_initial_state,
)
from loha.loader import LoaderService
from loha.rules import render_rules_text
from saved_state import commit_saved, holding
from runtime_helpers import FakeSmokeAdapter, IsolatedPaths, guard_system_adapter, other_install_markers


def _smoke_paths(root: Path) -> IsolatedPaths:
    # Model the non-group-writable /etc parent independently of the
    # developer's umask; production locking must reject replaceable roots.
    (root / "etc").mkdir(mode=0o755)
    run_dir = root / "run" / "loha"
    return IsolatedPaths(
        owner_uid=os.getuid(),
        etc_dir=root / "etc" / "loha",
        prefix=root / "prefix",
        run_dir=run_dir,
        systemd_unit_dir=root / "systemd",
        other_install_markers=other_install_markers(root),
    )


class _UnitFileAdapter(FakeSmokeAdapter):
    """The smoke host, with systemd knowing loha.service only while its unit file exists."""

    def run(self, argv, **kwargs):
        if tuple(argv) == ("systemctl", "show", "--property=LoadState", "--value", "loha.service"):
            state = "loaded\n" if self.paths.service_unit.exists() else "not-found\n"
            return subprocess.CompletedProcess(argv, 0, stdout=state, stderr="")
        return super().run(argv, **kwargs)


class SmokeFlowTests(unittest.TestCase):
    def setUp(self):
        guard_system_adapter(self)

    def test_repo_local_offline_smoke_flow(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        paths = _smoke_paths(root)
        adapter = _UnitFileAdapter(paths)
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales")

        config = _probe_initial_state(recommended_config(), adapter)
        config = config.as_dict()
        config["LOCALE"] = "en_US"

        upstream_target = detect_upstream_firewall_target(adapter, pve_nodes_dir=root / "pve-nodes")
        self.assertEqual("firewalld.service", upstream_target)

        deploy_result = _deploy_install_files(
            paths,
            sources=_resolve_install_sources(),
            dry_run=False,
            i18n=runtime,
        )
        self.assertTrue(deploy_result.ok)
        self.assertTrue((paths.cli_wrapper.parent / "loha-install").exists())

        from loha.config import normalize_mapping

        canonical = normalize_mapping(config)
        commit_saved(
            paths,
            config_text=render_canonical_text(canonical),
            rules_text=render_rules_text(type("Rules", (), {"backends": (), "ports": ()})()),
            source="installer",
            reason="install",
        )
        system_feature_result = holding(paths, lambda lock: _write_tuning_files(paths, canonical, adapter, lock=lock, i18n=runtime))
        self.assertTrue(system_feature_result.ok)
        activation_result = _start_service(paths, adapter, dry_run=False, i18n=runtime)
        self.assertTrue(activation_result.ok)

        loader = LoaderService(paths=paths, adapter=adapter)
        message = loader.reconcile()
        self.assertIn("Full ruleset initialized successfully", message)
        self.assertTrue(paths.debug_ruleset_file.exists())

        stop_message = loader.stop()
        self.assertIn("LOHA live rules removed successfully", stop_message)
        self.assertFalse(adapter.live_ruleset)
        self.assertFalse(paths.nft_drift_file.exists())

        restore_message = loader.reconcile()
        self.assertIn("Full ruleset initialized successfully", restore_message)
        self.assertTrue(adapter.live_ruleset)
        self.assertTrue(paths.nft_drift_file.exists())

        doctor_results = run_doctor(paths=paths, adapter=adapter)
        self.assertFalse(any(result.level == "fail" for result in doctor_results))
        self.assertIn("Doctor summary", summarize_doctor_results(doctor_results))

        output = io.StringIO()
        with redirect_stdout(output):
            status = cmd_uninstall(SimpleNamespace(non_interactive=True, purge=True, dry_run=False), paths, adapter=adapter)
        self.assertEqual(0, status, output.getvalue())

        self.assertFalse(paths.etc_dir.exists())
        self.assertFalse(paths.cli_wrapper.exists())
        self.assertFalse((paths.cli_wrapper.parent / "loha-install").exists())
        self.assertFalse(paths.loader_wrapper.exists())
        self.assertFalse(paths.package_root.exists())
        self.assertFalse(paths.share_dir.exists())
        self.assertFalse(paths.service_unit.exists())
        self.assertFalse(paths.run_dir.exists())
        self.assertFalse(paths.forwarding_sysctl.exists())
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())
        self.assertFalse(adapter.live_ruleset)
        self.assertNotIn("loha.service", adapter.enabled_units)
        self.assertNotIn("loha.service", adapter.active_units)

    def test_repo_local_offline_history_json_and_rollback_apply_flow(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        paths = _smoke_paths(root)
        adapter = FakeSmokeAdapter(paths)
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales")

        config = _probe_initial_state(recommended_config(), adapter)
        config = config.as_dict()
        config["LOCALE"] = "en_US"
        canonical = normalize_mapping(config)

        deploy_result = _deploy_install_files(
            paths,
            sources=_resolve_install_sources(),
            dry_run=False,
            i18n=runtime,
        )
        self.assertTrue(deploy_result.ok)
        commit_saved(
            paths,
            config_text=render_canonical_text(canonical),
            rules_text=render_rules_text(type("Rules", (), {"backends": (), "ports": ()})()),
            source="installer",
            reason="install",
        )
        system_feature_result = holding(paths, lambda lock: _write_tuning_files(paths, canonical, adapter, lock=lock, i18n=runtime))
        self.assertTrue(system_feature_result.ok)
        activation_result = _start_service(paths, adapter, dry_run=False, i18n=runtime)
        self.assertTrue(activation_result.ok)

        loader = LoaderService(paths=paths, adapter=adapter)
        loader.reconcile()

        commit_saved(
            paths,
            config_text=render_canonical_text(canonical),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\n",
            source="cli",
            reason="backend-add",
        )
        loader.reconcile()

        history_out = io.StringIO()
        with system_adapter_for_commands(adapter), redirect_stdout(history_out):
            history_exit = cmd_config_history(
                SimpleNamespace(
                    subcommand="show",
                    json=True,
                ), paths
            )
        history_payload = json.loads(history_out.getvalue())
        self.assertEqual(0, history_exit)
        self.assertEqual("history_show", history_payload["result"]["category"])
        self.assertGreaterEqual(len(history_payload["snapshots"]), 1)

        rollback_out = io.StringIO()

        def apply_loader(*_args, **_kwargs):
            return loader.reconcile(runtime=runtime)

        with patch(
            "loha.cli_service._service_reload",
            side_effect=apply_loader,
        ), patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(rollback_out):
            rollback_exit = cmd_config_rollback(
                SimpleNamespace(
                    selector="latest",
                    apply=True,
                    json=False,
                ), paths
            )
        self.assertEqual(0, rollback_exit, rollback_out.getvalue())
        self.assertEqual("", paths.rules_conf.read_text(encoding="utf-8"))
        self.assertIn("Full ruleset initialized successfully", rollback_out.getvalue())


if __name__ == "__main__":
    unittest.main()
