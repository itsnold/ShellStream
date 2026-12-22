"""Cross-platform loader compiler detection and invocation."""

from __future__ import annotations

import os
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional


class CompilerError(RuntimeError):
    """Raised when no compiler is available or compilation fails."""


@dataclass
class Compiler:
    kind: str  # "mingw" or "msvc"
    path: Optional[str] = None
    vcvars: Optional[str] = None

    def describe(self) -> str:
        if self.kind == "msvc":
            return f"MSVC ({self.path or self.vcvars})"
        return f"MinGW ({self.path})"


def _find_vcvars() -> Optional[str]:
    program_files_x86 = os.environ.get(
        "ProgramFiles(x86)", r"C:\Program Files (x86)"
    )
    vswhere = (
        Path(program_files_x86)
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
    if not vswhere.exists():
        return None
    try:
        result = subprocess.run(
            [
                str(vswhere),
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    install_path = result.stdout.strip().splitlines()[0].strip() if result.stdout.strip() else ""
    if not install_path:
        return None
    candidate = Path(install_path) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
    return str(candidate) if candidate.exists() else None


def find_compiler(preference: str = "auto") -> Compiler:
    if preference not in ("auto", "mingw", "msvc"):
        raise ValueError(f"unknown compiler preference: {preference!r}")

    if preference in ("auto", "mingw"):
        for name in (
            "x86_64-w64-mingw32-g++",
            "x86_64-w64-mingw32-g++-posix",
            "x86_64-w64-mingw32-g++-win32",
        ):
            found = shutil.which(name)
            if found:
                return Compiler("mingw", found)

    if preference in ("auto", "msvc") and os.name == "nt":
        cl = shutil.which("cl")
        if cl:
            return Compiler("msvc", cl)
        vcvars = _find_vcvars()
        if vcvars:
            return Compiler("msvc", None, vcvars)

    if preference == "msvc":
        raise CompilerError(
            "MSVC (cl.exe) was not found. Run from a Visual Studio Developer "
            "Command Prompt / install the C++ build tools, or use MinGW."
        )
    if preference == "mingw":
        raise CompilerError("x86_64-w64-mingw32-g++ was not found in PATH.")
    raise CompilerError(
        "No supported C++ compiler found. Install MinGW-w64 "
        "(x86_64-w64-mingw32-g++) or build on Windows with MSVC Build Tools."
    )


def compile_with(
    compiler: Compiler,
    loader_dir: Path,
    generated_dir: Path,
    output_exe: Path,
    *,
    debug: bool = False,
    log: Optional[Callable[[str], None]] = None,
) -> None:
    sources = sorted((loader_dir / "src").glob("*.cpp"))
    if not sources:
        raise CompilerError(f"no loader sources found in {loader_dir / 'src'}")
    include_dir = loader_dir / "include"
    cwd = str(output_exe.parent)

    if compiler.kind == "mingw":
        _compile_mingw(
            compiler,
            sources,
            include_dir,
            generated_dir,
            output_exe,
            debug=debug,
            log=log,
        )
        return
    if compiler.kind == "msvc":
        cl_args = [
            "/nologo",
            "/MP",
            "/std:c++17",
            "/O2",
            "/MT",
            "/EHsc",
            "/DUNICODE",
            "/D_UNICODE",
        ]
        if debug:
            cl_args.append("/DSS_DEBUG")
        cl_args += [
            f"/I{include_dir}",
            f"/I{generated_dir}",
            *[str(source) for source in sources],
            f"/Fe:{output_exe}",
            "/link",
            "winhttp.lib",
            "bcrypt.lib",
            "/SUBSYSTEM:WINDOWS",
        ]
        if compiler.path and not compiler.vcvars:
            command = [compiler.path, *cl_args]
        else:
            batch = output_exe.parent / "build_loader.bat"
            batch.write_text(
                "@echo off\r\n"
                f'call "{compiler.vcvars}" >nul\r\n'
                f"{subprocess.list2cmdline(['cl', *cl_args])}\r\n"
                "if errorlevel 1 exit /b %errorlevel%\r\n",
                encoding="ascii",
                errors="replace",
            )
            command = ["cmd.exe", "/d", "/c", str(batch)]
    else:
        raise CompilerError(f"unsupported compiler kind: {compiler.kind}")

    if log:
        log("Command: " + subprocess.list2cmdline(command))

    try:
        process = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=300,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CompilerError(f"failed to run compiler: {exc}") from exc

    output = (process.stdout or "") + (process.stderr or "")
    if log:
        for line in output.splitlines():
            if line.strip():
                log(line)
    if process.returncode != 0:
        raise CompilerError(
            f"compilation failed with exit code {process.returncode}:\n{output.strip()}"
        )
    if not output_exe.exists() or output_exe.stat().st_size == 0:
        raise CompilerError("compiler succeeded but did not produce loader.exe")


def _compile_mingw(
    compiler: Compiler,
    sources: list[Path],
    include_dir: Path,
    generated_dir: Path,
    output_exe: Path,
    *,
    debug: bool,
    log: Optional[Callable[[str], None]],
) -> None:
    cc = str(compiler.path)
    cwd = str(output_exe.parent)
    object_dir = output_exe.parent / "obj"
    object_dir.mkdir(parents=True, exist_ok=True)

    base_flags = [cc, "-std=c++17", "-O2", "-DUNICODE", "-D_UNICODE"]
    if debug:
        base_flags.append("-DSS_DEBUG")
    base_flags += [f"-I{include_dir}", f"-I{generated_dir}"]

    compile_jobs = []
    for source in sources:
        object_path = object_dir / f"{source.stem}.o"
        command = [*base_flags, "-c", str(source), "-o", str(object_path)]
        compile_jobs.append((source, object_path, command))

    workers = max(1, min(len(compile_jobs), os.cpu_count() or 2, 8))
    if log:
        log(f"Compiling {len(compile_jobs)} source files ({workers} workers)...")

    def run_compile(job: tuple[Path, Path, list[str]]):
        source, object_path, command = job
        try:
            process = subprocess.run(
                command,
                cwd=cwd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=300,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return source, object_path, -1, f"failed to run compiler: {exc}"
        output = f"{process.stdout or ''}{process.stderr or ''}"
        return source, object_path, process.returncode, output

    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(run_compile, compile_jobs))

    failures = []
    for source, _object_path, returncode, output in results:
        if log:
            for line in output.splitlines():
                if line.strip():
                    log(line)
        if returncode != 0:
            failures.append(
                f"{source.name} (exit {returncode}):\n{output.strip()}"
            )
    if failures:
        raise CompilerError("compilation failed:\n" + "\n".join(failures))

    objects = [str(object_path) for _, object_path, _ in compile_jobs]
    link_command = [
        cc,
        "-mwindows",
        "-static",
        "-s",
        *objects,
        "-o",
        str(output_exe),
        "-lwinhttp",
        "-lbcrypt",
    ]
    if log:
        log("Link: " + subprocess.list2cmdline(link_command))
    try:
        process = subprocess.run(
            link_command,
            cwd=cwd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=300,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CompilerError(f"failed to run linker: {exc}") from exc
    output = f"{process.stdout or ''}{process.stderr or ''}"
    if log:
        for line in output.splitlines():
            if line.strip():
                log(line)
    if process.returncode != 0:
        raise CompilerError(
            f"link failed with exit code {process.returncode}:\n{output.strip()}"
        )
    if not output_exe.exists() or output_exe.stat().st_size == 0:
        raise CompilerError("compiler succeeded but did not produce loader.exe")
