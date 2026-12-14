import json
import os
import re
import subprocess
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

from PySide6.QtCore import QThread, Signal


FROZEN = getattr(sys, "frozen", False)
RESOURCE_DIRECTORY = Path(sys._MEIPASS) if FROZEN else Path(__file__).resolve().parent
APP_DIRECTORY = Path(sys.executable).resolve().parent if FROZEN else RESOURCE_DIRECTORY.parent
BACKEND = RESOURCE_DIRECTORY / "Porownywarka.ps1"
DATA = Path(os.environ.get("CONTEXT_MASTER_DATA") or APP_DIRECTORY).resolve()
MONITOR_STATE = DATA / "ostatni-stan-menu.json"
SNAPSHOTS = DATA / "Zapisane stany"
OBSERVATIONS = DATA / "obserwacje.json"
OBSERVATION_SCANS = DATA / "obserwacje.skany.jsonl"
HISTORY = DATA / "zmiany-polaczone.jsonl"
LEGACY_HISTORY = DATA / "zmiany.jsonl"
FIELDS = ("Id", "Name", "Kind", "Scope", "State", "Target", "Source", "Details")
ADDED_SCOPES = (
    "clsid\\{20d04fe0-3aea-1069-a2d8-08002b30309d}",
    "clsid\\{645ff040-5081-101b-9f08-00aa002f954e}",
    "clsid\\{031e4825-7b94-4dc3-b131-e946b44c8dd5}",
    "libraryfolder",
)


def command(mode, *args):
    system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    shell = system / "Sysnative" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not shell.is_file():
        shell = system / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return [str(shell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(BACKEND), "-Mode", mode, *map(str, args)]


def extension_for(text):
    text = text.strip().lower().lstrip(".")
    if not text:
        return ""
    if not re.fullmatch(r"[\w+-]{1,32}", text):
        raise ValueError("Podaj rozszerzenie, np. mp3.")
    return f".{text}"


def read_snapshot(path):
    snapshot = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if (not isinstance(snapshot, dict) or snapshot.get("Version") != 1
            or not isinstance(snapshot.get("Entries"), list)
            or any(not isinstance(item, dict) or not item.get("Id") for item in snapshot["Entries"])):
        raise ValueError("Plik nie jest zapisem z Porównywarki.")
    return snapshot


def read_monitor_state():
    try:
        snapshot = read_snapshot(MONITOR_STATE)
    except FileNotFoundError:
        return None
    if snapshot.get("Extension") or not snapshot["Entries"] or any(
        not isinstance(entry["Id"], str) for entry in snapshot["Entries"]
    ):
        raise ValueError("Nieprawidłowy stan monitora menu.")
    return snapshot


def save_monitor_state(snapshot):
    MONITOR_STATE.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=MONITOR_STATE.parent, delete=False) as file:
        temporary = Path(file.name)
    try:
        temporary.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
        os.replace(temporary, MONITOR_STATE)
    finally:
        temporary.unlink(missing_ok=True)


def capture_snapshot(extension=""):
    with TemporaryDirectory(prefix="ContextMaster-") as directory:
        output = Path(directory) / "snapshot.json"
        arguments = ["-IncludeSubmenus", "-OutputPath", output]
        if extension:
            arguments += ["-Extension", extension]
        result = subprocess.run(
            command("Capture", *arguments), capture_output=True, timeout=60,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode or not output.is_file():
            detail = result.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(detail or "Windows nie zwrócił zapisu rejestracji menu.")
        return read_snapshot(output)


def compare_snapshots(before, after):
    if (before.get("Extension") or "").casefold() != (after.get("Extension") or "").casefold():
        raise ValueError("Oba stany muszą mieć to samo rozszerzenie.")
    left = {entry["Id"].casefold(): entry for entry in before["Entries"]}
    right = {entry["Id"].casefold(): entry for entry in after["Entries"]}
    differences = []
    for key in sorted(left.keys() | right.keys()):
        old, new = left.get(key), right.get(key)
        if old is not None and new is not None:
            if all(old.get(field) == new.get(field) for field in FIELDS):
                continue
            change = "Zmieniono"
        else:
            entry = new or old
            if entry.get("Nested") and not (before.get("IncludesSubmenus") and after.get("IncludesSubmenus")):
                continue
            if "FileTypes" not in before or "FileTypes" not in after:
                if (entry.get("Scope", "").casefold() in ADDED_SCOPES
                        or "\\-contextmenuhandlers\\" in key):
                    continue
            change = "Dodano" if new else "Usunięto"
            if entry.get("Kind") == "Rozszerzenie MSIX":
                missing = before if new else after
                family = key.split("|", 2)[1]
                if "AppxInventoryAvailable" in missing:
                    uncertain = not missing["AppxInventoryAvailable"] or family in {
                        value.casefold() for value in missing.get("AppxFailures", [])
                    }
                else:
                    uncertain = not missing.get("AppxComplete")
                if uncertain:
                    change = "MSIX – do weryfikacji"
        differences.append({"Change": change, "Old": old, "New": new})
    return differences


def read_history():
    batches, errors = {}, []
    for path in (LEGACY_HISTORY, HISTORY):
        if not path.is_file():
            continue
        try:
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                    batches[row["Id"]] = row
                except (ValueError, KeyError, TypeError):
                    errors.append(f"{path.name} zawiera niepełny zapis.")
        except OSError as exc:
            errors.append(str(exc))
    return sorted(batches.values(), key=lambda row: row.get("At", ""), reverse=True), errors


def append_history(batch):
    HISTORY.parent.mkdir(parents=True, exist_ok=True)
    with HISTORY.open("a", encoding="utf-8") as file:
        file.write("\n" + json.dumps(batch, ensure_ascii=False))


class SnapshotWorker(QThread):
    def __init__(self, extension, parent=None):
        super().__init__(parent)
        self.extension = extension
        self.snapshot = None
        self.error = None

    def run(self):
        try:
            self.snapshot = capture_snapshot(self.extension)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            self.error = str(exc)


class MenuStream(QThread):
    message = Signal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.process = None
        self.stop_file = None

    def run(self):
        try:
            with TemporaryDirectory() as directory:
                self.stop_file = Path(directory) / "stop"
                if self.isInterruptionRequested():
                    return
                with subprocess.Popen(
                    command("MenuStream", "-ObservationPath", OBSERVATIONS, "-StopPath", self.stop_file),
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    encoding="utf-8", errors="replace", creationflags=subprocess.CREATE_NO_WINDOW,
                ) as process:
                    self.process = process
                    for line in process.stdout:
                        try:
                            result = json.loads(line.lstrip("\ufeff"))
                        except ValueError:
                            if line.strip():
                                self.message.emit({"Type": "Warning", "Message": line.strip()})
                        else:
                            self.message.emit(result)
        except OSError as exc:
            self.message.emit({"Type": "Warning", "Message": str(exc)})
        finally:
            self.stop_file = self.process = None
        if not self.isInterruptionRequested():
            self.message.emit({"Type": "Stopped"})

    def stop(self):
        self.requestInterruption()
        stop_file = self.stop_file
        if stop_file is not None:
            try:
                stop_file.touch()
            except OSError:
                pass
        if self.wait(5000):
            return
        process = self.process
        if process is not None and process.poll() is None:
            process.terminate()
        self.wait()
