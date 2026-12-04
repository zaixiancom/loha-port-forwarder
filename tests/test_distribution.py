import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path


class DistributionTests(unittest.TestCase):
    def test_source_wrappers_ignore_malicious_cwd_and_python_environment(self):
        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as raw_temp_dir:
            temp_dir = Path(raw_temp_dir)
            malicious_cwd = temp_dir / "malicious-cwd"
            malicious_cwd.mkdir()
            marker = temp_dir / "executed"
            malicious_package = malicious_cwd / "loha"
            malicious_package.mkdir()
            (malicious_package / "__init__.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('cwd package')\n",
                encoding="utf-8",
            )
            (malicious_package / "cli.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('cwd cli')\n",
                encoding="utf-8",
            )
            (malicious_cwd / "sitecustomize.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('sitecustomize')\n",
                encoding="utf-8",
            )
            fake_python = malicious_cwd / "python-from-env"
            fake_python.write_text(
                f"#!/bin/sh\nprintf 'python env executed' > {str(marker)!r}\nexit 99\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            fake_path_python3 = malicious_cwd / "python3"
            fake_path_python3.write_text(fake_python.read_text(encoding="utf-8"), encoding="utf-8")
            fake_path_python3.chmod(0o755)
            fake_dirname = malicious_cwd / "dirname"
            fake_dirname.write_text(
                f"#!/bin/sh\nprintf 'dirname executed' > {str(marker)!r}\nexec /usr/bin/dirname \"$@\"\n",
                encoding="utf-8",
            )
            fake_dirname.chmod(0o755)

            environment = {
                **os.environ,
                "PATH": f"{malicious_cwd}:/usr/bin:/bin",
                "PYTHON": str(fake_python),
                "PYTHONHOME": str(malicious_cwd),
                "PYTHONPATH": str(malicious_cwd),
            }
            for wrapper in (
                repo_root / "install.sh",
                repo_root / "uninstall.sh",
                repo_root / "src" / "loader.sh",
                repo_root / "src" / "loha-cli.sh",
            ):
                # Only root-owned system directories: a group-writable /usr/local must not supply the interpreter.
                self.assertEqual(
                    "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH",
                    wrapper.read_text(encoding="utf-8").splitlines()[2],
                    wrapper,
                )
                completed = subprocess.run(
                    [str(wrapper), "--help"],
                    cwd=malicious_cwd,
                    env=environment,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(0, completed.returncode, (wrapper, completed.stdout, completed.stderr))
                self.assertIn("usage:", completed.stdout)

            self.assertFalse(marker.exists())

    def test_startup_refuses_anything_but_a_loha_module(self):
        from loha import startup

        for argv in ([], ["os"], ["loha"], ["lohax.cli"], ["-m", "loha.cli"]):
            with self.subTest(argv=argv), mock.patch.object(sys, "path", list(sys.path)), mock.patch.object(
                sys, "argv", ["startup.py", *argv]
            ), mock.patch("loha.startup.runpy.run_module") as run_module:
                path, arguments = list(sys.path), list(sys.argv)
                with self.assertRaises(SystemExit) as refused:
                    startup.main(argv)
                self.assertEqual("usage: startup.py loha.<module> [args ...]", refused.exception.code)
                run_module.assert_not_called()
                self.assertEqual((path, arguments), (sys.path, sys.argv))

    def test_startup_runs_a_module_with_only_the_package_and_standard_library(self):
        # The wrappers run startup.py before anything else; it must import no
        # more than runpy needs and leave sys.path at the package plus stdlib.
        repo_root = Path(__file__).resolve().parents[1]
        probe = "import sys\nprint(repr((sys.path, sorted(sys.modules), sys.argv)))\n"
        # The isolated path, worked out the way the standard library documents it.
        reference = (
            "import __future__, runpy, sys, sysconfig\n"
            "from pathlib import Path\n"
            "from typing import Sequence\n"
            "configured = sysconfig.get_paths()\n"
            "paths = list(dict.fromkeys([configured['stdlib'], configured['platstdlib'],\n"
            "    sysconfig.get_config_var('DESTSHARED'), *(p for p in sys.path if p.endswith('.zip'))]))\n"
            "root, *rest = sys.argv[1:]\n"
            "sys.path[:] = [root, *paths]\n"
            "sys.argv[:] = ['loha.probe', *rest]\n"
            "runpy.run_module('loha.probe', run_name='__main__', alter_sys=True)\n"
        )
        with tempfile.TemporaryDirectory() as raw_temp_dir:
            package_root = Path(raw_temp_dir).resolve()
            shutil.copytree(repo_root / "src" / "loha", package_root / "loha")
            (package_root / "loha" / "probe.py").write_text(probe, encoding="utf-8")
            started = subprocess.run(
                [sys.executable, "-I", "-S", str(package_root / "loha" / "startup.py"), "loha.probe", "a", "b"],
                check=True, capture_output=True, text=True,
            )
            # Run as a file, as the wrappers run startup.py.
            (package_root / "reference.py").write_text(reference, encoding="utf-8")
            expected = subprocess.run(
                [sys.executable, "-I", "-S", str(package_root / "reference.py"), str(package_root), "a", "b"],
                check=True, capture_output=True, text=True,
            )
        self.assertEqual(expected.stdout, started.stdout)

    def test_isolated_startup_keeps_ssl_dynamic_modules_available(self):
        repo_root = Path(__file__).resolve().parents[1]
        code = f"""
import runpy
import sys

sys.argv = [{str(repo_root / 'src' / 'loha' / 'startup.py')!r}, 'loha.cli', '--help']
try:
    runpy.run_path(sys.argv[0], run_name='__main__')
except SystemExit as exc:
    assert exc.code == 0, exc.code
import ssl
import _ssl
print(ssl.OPENSSL_VERSION)
print(_ssl.__name__)
"""
        completed = subprocess.run(
            ["/usr/bin/python3", "-I", "-S", "-c", code],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIn("OpenSSL", completed.stdout)
        self.assertIn("_ssl", completed.stdout)

    def test_background_update_check_ignores_malicious_cwd_and_python_environment(self):
        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as raw_temp_dir:
            temp_dir = Path(raw_temp_dir)
            malicious_cwd = temp_dir / "malicious-cwd"
            malicious_cwd.mkdir()
            marker = temp_dir / "executed"
            malicious_package = malicious_cwd / "loha"
            malicious_package.mkdir()
            (malicious_package / "__init__.py").write_text("", encoding="utf-8")
            (malicious_package / "cli.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('cwd cli')\n",
                encoding="utf-8",
            )
            (malicious_cwd / "sitecustomize.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('sitecustomize')\n",
                encoding="utf-8",
            )
            environment = {
                **os.environ,
                "PYTHONPATH": f"{repo_root / 'src'}:{malicious_cwd}",
            }
            code = (
                "import os, sys; "
                "sys.path = [item for item in sys.path if item not in ('', os.getcwd())]; "
                "from loha.update import spawn_background_auto_check; "
                "raise SystemExit(0 if spawn_background_auto_check() else 1)"
            )
            completed = subprocess.run(
                ["/usr/bin/python3", "-S", "-c", code],
                cwd=malicious_cwd,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            for _ in range(40):
                if marker.exists():
                    break
                import time

                time.sleep(0.05)
            self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
