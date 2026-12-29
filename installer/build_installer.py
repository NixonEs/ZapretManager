from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_FILE = ROOT / "installer" / "ZapretManagerSetup.cs"
DEFAULT_OUTPUT = ROOT / "dist" / "ZapretManager-Setup.exe"
ICON_PATH = ROOT / "assets" / "app_icon.ico"
CSC_PATH = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
MAX_INSTALLER_BYTES = 250 * 1024


def build_installer(output_path: Path | None = None) -> Path:
    if not CSC_PATH.is_file():
        raise FileNotFoundError(
            f"C# compiler not found at {CSC_PATH}. "
            "Install .NET Framework 4.x Developer/Runtime components."
        )
    if not SOURCE_FILE.is_file():
        raise FileNotFoundError(f"Installer source file not found: {SOURCE_FILE}")

    target = Path(output_path).resolve() if output_path is not None else DEFAULT_OUTPUT
    target.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        str(CSC_PATH),
        "/nologo",
        "/codepage:65001",
        "/target:winexe",
        "/optimize+",
        "/platform:anycpu",
        "/r:System.Windows.Forms.dll",
        "/r:System.Drawing.dll",
        "/r:System.IO.Compression.dll",
        "/r:System.IO.Compression.FileSystem.dll",
        "/r:System.Web.Extensions.dll",
        f"/out:{target}",
    ]
    if ICON_PATH.is_file():
        cmd.append(f"/win32icon:{ICON_PATH}")
    cmd.append(str(SOURCE_FILE))

    result = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        details = "\n".join(part for part in (result.stdout.strip(), result.stderr.strip()) if part)
        raise RuntimeError(f"csc.exe failed with exit code {result.returncode}:\n{details}")

    if not target.is_file():
        raise RuntimeError(f"Compilation succeeded but output file is missing: {target}")

    size_bytes = target.stat().st_size
    size_kb = size_bytes / 1024.0
    print(f"Built online installer: {target} ({size_kb:.2f} KB)")
    if size_bytes >= MAX_INSTALLER_BYTES:
        raise RuntimeError(
            f"Installer size {size_bytes} bytes ({size_kb:.2f} KB) exceeds limit of {MAX_INSTALLER_BYTES} bytes."
        )

    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build ZapretManager native C# online installer.")
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Output executable path (default: dist/ZapretManager-Setup.exe)",
    )
    args = parser.parse_args(argv)
    build_installer(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
