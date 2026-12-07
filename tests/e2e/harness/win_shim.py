"""Cross-platform CLI shim builder and PATH helpers for E2E tests."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

CSC_EXE = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")

_CS_SHIM_SOURCE = r"""
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;

internal static class ShimLauncher
{
    private static string QuoteArg(string arg)
    {
        if (arg == null) return "\"\"";
        if (arg.Length == 0) return "\"\"";
        bool needsQuotes = false;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (char.IsWhiteSpace(c) || c == '"')
            {
                needsQuotes = true;
                break;
            }
        }
        if (!needsQuotes) return arg;

        StringBuilder sb = new StringBuilder();
        sb.Append('"');
        int backslashes = 0;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }
        if (backslashes > 0)
        {
            sb.Append('\\', backslashes * 2);
        }
        sb.Append('"');
        return sb.ToString();
    }

    private static int Main(string[] args)
    {
        string exePath = Assembly.GetExecutingAssembly().Location;
        string dir = Path.GetDirectoryName(exePath);
        string stem = Path.GetFileNameWithoutExtension(exePath);
        string entryPy = Path.Combine(dir, stem + "_entry.py");
        if (!File.Exists(entryPy))
        {
            Console.Error.WriteLine("[win_shim] Missing entry script: " + entryPy);
            return 127;
        }

        string pythonExe = "python.exe";
        using (StreamReader reader = new StreamReader(entryPy, Encoding.UTF8))
        {
            string firstLine = reader.ReadLine();
            if (firstLine != null && firstLine.StartsWith("#!"))
            {
                string candidate = firstLine.Substring(2).Trim();
                if (candidate.Length > 0)
                {
                    pythonExe = candidate;
                }
            }
        }

        StringBuilder argBuilder = new StringBuilder();
        argBuilder.Append(QuoteArg(entryPy));
        for (int i = 0; i < args.Length; i++)
        {
            argBuilder.Append(' ');
            argBuilder.Append(QuoteArg(args[i]));
        }

        ProcessStartInfo psi = new ProcessStartInfo();
        psi.FileName = pythonExe;
        psi.Arguments = argBuilder.ToString();
        psi.UseShellExecute = false;

        using (Process proc = Process.Start(psi))
        {
            proc.WaitForExit();
            return proc.ExitCode;
        }
    }
}
"""


class ShimBuilder:
    """Builds native Windows, Windows fallback, or POSIX shell CLI shims."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.template_exe: Path | None = None
        self.uses_exe = False
        self._compile_template()

    def _compile_template(self) -> None:
        if os.name != "nt" or not CSC_EXE.is_file():
            return
        cs_path = self.cache_dir / "shim_launcher.cs"
        exe_path = self.cache_dir / "shim_template.exe"
        cs_path.write_text(_CS_SHIM_SOURCE.strip() + "\n", encoding="utf-8")
        proc = subprocess.run(
            [str(CSC_EXE), "/nologo", "/optimize+", f"/out:{exe_path}", str(cs_path)],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            shell=False,
        )
        if proc.returncode == 0 and exe_path.is_file():
            self.template_exe = exe_path
            self.uses_exe = True

    def make_exe_shim(
        self,
        dir_path: Path,
        name: str,
        target_py: Path,
        python_exe: str | None = None,
    ) -> Path:
        """Create a platform-native CLI shim invoking `<target_py>`."""
        dir_path = Path(dir_path)
        dir_path.mkdir(parents=True, exist_ok=True)
        target_py = Path(target_py).resolve()
        py_exec = str(Path(python_exe or sys.executable).resolve())

        entry_py = dir_path / f"{name}_entry.py"
        entry_code = (
            f"#!{py_exec}\n"
            "import runpy\n"
            "import sys\n"
            f"_TARGET = {repr(str(target_py))}\n"
            "sys.argv[0] = _TARGET\n"
            "runpy.run_path(_TARGET, run_name='__main__')\n"
        )
        entry_py.write_text(entry_code, encoding="utf-8")

        if self.template_exe is not None and self.template_exe.is_file():
            shim_exe = dir_path / f"{name}.exe"
            shutil.copy2(self.template_exe, shim_exe)
            return shim_exe

        if os.name != "nt":
            shim_path = dir_path / name
            shim_path.write_text(
                "#!/bin/sh\n"
                f"exec {shlex.quote(py_exec)} {shlex.quote(str(entry_py))} \"$@\"\n",
                encoding="utf-8",
                newline="\n",
            )
            shim_path.chmod(0o755)
            return shim_path

        shim_cmd = dir_path / f"{name}.cmd"
        shim_cmd.write_text(
            f'@echo off\r\n"{py_exec}" "{entry_py}" %*\r\n',
            encoding="utf-8",
        )
        return shim_cmd


def strip_orca_from_path(path_value: str | None = None) -> str:
    """Remove any directory containing a real or shimmed `orca` CLI from PATH."""
    raw = os.environ.get("PATH", "") if path_value is None else path_value
    kept: list[str] = []
    for entry in raw.split(os.pathsep):
        cleaned = entry.strip().strip('"')
        if not cleaned:
            continue
        p = Path(cleaned)
        if (p / "orca.exe").is_file() or (p / "orca.cmd").is_file() or (
            os.name != "nt" and (p / "orca").is_file()
        ):
            continue
        kept.append(entry)
    return os.pathsep.join(kept)


def prepend_path(dir_path: Path, path_value: str | None = None) -> str:
    """Prepend `dir_path` to a PATH string cleanly."""
    raw = os.environ.get("PATH", "") if path_value is None else path_value
    parts = [str(Path(dir_path).resolve())]
    if raw:
        parts.append(raw)
    return os.pathsep.join(parts)
