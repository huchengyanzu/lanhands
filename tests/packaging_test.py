"""Smoke test the exact nested actions/download-artifact layout."""
import hashlib
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = [
    "aarch64-apple-darwin", "x86_64-apple-darwin", "universal-apple-darwin",
    "x86_64-unknown-linux-musl", "x86_64-pc-windows-msvc",
]


class Distribution(unittest.TestCase):
    def test_nested_inputs_executables_checksums_and_repeat(self):
        with TemporaryDirectory(prefix="lanhands dist ") as temp:
            src = Path(temp) / "artifacts"
            dst = Path(temp) / "dist"
            version = "0.1.0-test.1"
            out = dst / version
            for target in TARGETS:
                parent = src if target.startswith("universal-") else src / ("lanhands-" + target)
                parent.mkdir(parents=True, exist_ok=True)
                ext = ".exe" if "windows" in target else ""
                for binary in ("lanctl", "lanctld"):
                    f = parent / f"{binary}-{version}-{target}{ext}"
                    f.write_text(f"{target}/{binary}")
                    f.chmod(0o600)
            command = ["bash", str(ROOT / "packaging/make_dist.sh"), "--src-dir", str(src),
                       "--dist-root", str(dst), "--version", version]
            subprocess.run(command, check=True, capture_output=True)
            manifest = (out / "SHA256SUMS").read_bytes()
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual(manifest, (out / "SHA256SUMS").read_bytes())
            self.assertEqual(len(manifest.splitlines()), 6)
            for row in manifest.decode().splitlines():
                digest, name = row.split("  ")
                self.assertEqual(digest, hashlib.sha256((out / name).read_bytes()).hexdigest())
            for target in TARGETS:
                prefix = f"lanhands-{version}-{target}"
                if "windows" in target:
                    with zipfile.ZipFile(out / (prefix + ".zip")) as z:
                        self.assertEqual(z.namelist(), ["lanctl.exe", "lanctld.exe", "LICENSE"])
                        self.assertEqual(z.read("LICENSE"), (ROOT / "LICENSE").read_bytes())
                        self.assertEqual(z.getinfo("LICENSE").external_attr >> 16 & 0o777, 0o644)
                        for name in ["lanctl.exe", "lanctld.exe"]:
                            self.assertEqual(z.read(name).decode(), f"{target}/{Path(name).stem}")
                else:
                    with tarfile.open(out / (prefix + ".tar.gz")) as t:
                        self.assertEqual(t.getnames(), ["lanctl", "lanctld", "LICENSE"])
                        self.assertEqual(t.extractfile("LICENSE").read(), (ROOT / "LICENSE").read_bytes())
                        self.assertEqual(t.getmember("LICENSE").mode, 0o644)
                        for member in [t.getmember("lanctl"), t.getmember("lanctld")]:
                            self.assertEqual(member.mode, 0o755)
                            data = t.extractfile(member).read().decode()
                            self.assertEqual(data, f"{target}/{member.name}")
            f.unlink()
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertEqual(manifest, (out / "SHA256SUMS").read_bytes())


if __name__ == "__main__":
    unittest.main()
