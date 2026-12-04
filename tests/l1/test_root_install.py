"""release/verify/root-install.txt run as root, as the manuals have it run."""

import hashlib
import io
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT_INSTALL = Path(__file__).resolve().parents[2] / "release" / "verify" / "root-install.txt"
STAGE_TEMPLATE = "/tmp/loha-source.XXXXXX"
# Stands in for the installer: reports who owns it and its directory, their modes, and how Python started.
STARTUP = b"""import os, stat, sys
for path in (__file__, os.path.dirname(__file__)):
    info = os.stat(path)
    print("OWNER", info.st_uid, info.st_gid, "MODE", oct(stat.S_IMODE(info.st_mode)))
print("FLAGS", sys.flags.isolated, sys.flags.no_site)
"""


@unittest.skipUnless(os.geteuid() == 0, "the privileged install step runs as root")
class RootInstallAsRootTests(unittest.TestCase):
    def test_what_root_extracts_belongs_to_root_with_modes_from_umask_022(self):
        # Run as root, tar restores the owner and the modes an archive records unless told not to. Neither may
        # carry over: the stage would hold files another user owns, or that others can write, before root runs them.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for name, mode, data in (("src", 0o777, None), ("src/loha", 0o777, None),
                                         ("src/loha/startup.py", 0o666, STARTUP)):
                    member = tarfile.TarInfo(name)
                    member.uid = member.gid = 4242
                    member.mode = mode
                    if data is None:
                        member.type = tarfile.DIRTYPE
                        tar.addfile(member)
                    else:
                        member.size = len(data)
                        tar.addfile(member, io.BytesIO(data))
            archive = root / "source.tar"
            archive.write_bytes(buffer.getvalue())
            script = ROOT_INSTALL.read_text(encoding="utf-8")
            self.assertEqual(1, script.count(STAGE_TEMPLATE))
            script = script.replace(STAGE_TEMPLATE, f"{root}/stage.XXXXXX")
            digest = hashlib.sha256(buffer.getvalue()).hexdigest()
            # umask 0 and no inherited environment: the modes below must come from the umask the file sets itself.
            result = subprocess.run(["sh", "-eu", "-c", script, "loha-root-install", str(archive), digest, "--dry-run"],
                                    capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin"}, umask=0)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(["OWNER 0 0 MODE 0o644", "OWNER 0 0 MODE 0o755", "FLAGS 1 1"], result.stdout.splitlines())
            self.assertEqual([], list(root.glob("stage.*")))


if __name__ == "__main__":
    unittest.main()
