import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory


def build():
    source = Path(__file__).resolve().parent
    project = source.parent
    executable = "ContextMasterPro.exe"
    icon = source / "ContextMasterPro.ico"
    backend = source / "Porownywarka.ps1"
    with TemporaryDirectory(prefix="context-master-build-", dir=project) as directory:
        build_dir = Path(directory)
        subprocess.run(
            [
                sys.executable, "-m", "PyInstaller", "--noconfirm", "--onefile", "--windowed",
                "--name", "ContextMasterPro", "--icon", str(icon),
                "--distpath", str(build_dir), "--workpath", str(build_dir / "work"),
                "--specpath", str(build_dir),
                "--add-data", f"{icon}:.", "--add-data", f"{backend}:.",
                str(source / "ContextManagerApp.py"),
            ],
            cwd=source,
            check=True,
        )
        # A file moved out of the build directory keeps its Windows access rules.
        with NamedTemporaryFile(dir=project, prefix=".context-master-", suffix=".tmp", delete=False) as staged:
            staged_path = Path(staged.name)
        try:
            shutil.copyfile(build_dir / executable, staged_path)
            subprocess.run(
                [str(Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"), str(staged_path), "/reset"],
                check=True,
            )
            os.replace(staged_path, project / executable)
        finally:
            staged_path.unlink(missing_ok=True)


if __name__ == "__main__":
    build()
