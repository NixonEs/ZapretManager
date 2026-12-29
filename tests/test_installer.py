from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = ROOT / "installer" / "build_installer.py"
SOURCE_FILE = ROOT / "installer" / "ZapretManagerSetup.cs"
MIN_EXE_BYTES = 5 * 1024
MAX_EXE_BYTES = 250 * 1024


class OnlineInstallerTest(unittest.TestCase):
    def test_compile_installer_and_verify_pe(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output_exe = Path(tmpdir) / "ZapretManager-Setup.exe"
            proc = subprocess.run(
                [sys.executable, str(BUILD_SCRIPT), "--output", str(output_exe)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"build_installer.py failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            self.assertTrue(output_exe.is_file(), "Compiled installer executable was not created")

            data = output_exe.read_bytes()
            self.assertTrue(data.startswith(b"MZ"), "Compiled file does not start with PE signature MZ")
            self.assertGreater(len(data), MIN_EXE_BYTES, f"Installer unexpectedly tiny: {len(data)} bytes")
            self.assertLess(len(data), MAX_EXE_BYTES, f"Installer unexpectedly large: {len(data)} bytes")
            # .NET stores string literals as UTF-16LE in #US metadata heap; confirm Cyrillic compiled cleanly.
            self.assertIn("Установка ZapretManager".encode("utf-16le"), data)

            version_proc = subprocess.run(
                [str(output_exe), "--version"],
                cwd=tmpdir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            self.assertEqual(version_proc.returncode, 0, f"--version failed: {version_proc.stderr}")

    def test_static_security_and_behavior_markers(self) -> None:
        src = SOURCE_FILE.read_text(encoding="utf-8")

        # TLS 1.2 enforcement
        self.assertIn("SecurityProtocolType", src)
        self.assertIn("3072", src)

        # GitHub API and SHA-256 verification
        self.assertIn("https://api.github.com/repos/NixonEs/ZapretManager/releases/latest", src)
        self.assertIn("SHA256SUMS.txt", src)
        self.assertIn("SHA256.Create()", src)

        # Trusted HTTPS host allowlist
        for host in (
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "api.github.com",
        ):
            self.assertIn(f'"{host}"', src)
        self.assertIn("Uri.UriSchemeHttps", src)

        # Zip-slip protection and single prefix stripping
        self.assertIn("Path.GetFullPath", src)
        self.assertIn("Path.DirectorySeparatorChar", src)
        self.assertIn("StartsWith(installRootWithSep", src)

        # LOCALAPPDATA target and safe upgrade preservation
        self.assertIn("SpecialFolder.LocalApplicationData", src)
        self.assertIn('"ZapretManager"', src)
        self.assertIn('"app_config.json"', src)
        self.assertIn('"-user.txt"', src)

        # Ensure no accidental C# 6+ string interpolation or null-conditional syntax
        self.assertNotIn('$"', src)
        self.assertNotIn("?.", src)


if __name__ == "__main__":
    unittest.main()
