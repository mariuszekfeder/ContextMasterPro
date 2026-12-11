import winreg
import os
import re
import subprocess
import hashlib
import codecs
import tempfile
from datetime import datetime
from pathlib import Path
from PorownywarkaBridge import APP_DIRECTORY


class ContextAdvancedCore:
    """Silnik v8.5 Auditor PRO. Zawiera Security Gateway, Trust Scanner, Watcher oraz Walidator SHA-256."""
    
    TARGET_MAP = {
        "Wszystkie pliki": r"*\shell", "Foldery": r"Directory\shell",
        "Tło folderu": r"Directory\Background\shell",
        "Tło pulpitu": r"DesktopBackground\shell", "Dyski": r"Drive\shell"
    }

    def __init__(self):
        self.backup_directory = APP_DIRECTORY / "Backups"

    def _get_target_path(self, target: str) -> str:
        if target in self.TARGET_MAP: return self.TARGET_MAP[target]
        if target.startswith("."): return rf"SystemFileAssociations\{target}\shell"
        MAP_REVERSE = {"PLIKI": r"*\shell", "FOLDERY": r"Directory\shell", "PULPIT": r"Directory\Background\shell", "DYSKI": r"Drive\shell"}
        for k, v in MAP_REVERSE.items():
            if k in target: return v
        return r"*\shell"

    def validate_command_syntax(self, command: str) -> tuple:
        """[SECURITY GATEWAY] Weryfikuje poprawność cudzysłowów i parametrów."""
        if not command:
            return False, "Komenda nie może być pusta."
        if command.count('"') % 2 != 0:
            return False, "Błąd składni: Niezbalansowana liczba cudzysłowów (\")."
        if "%1" not in command and "%V" not in command and "powershell" not in command.lower():
            return True, "Ostrzeżenie: Brak przekazywania argumentu pliku (%1 lub %V)."
        return True, "Składnia poprawna."

    def verify_file_trust(self, file_path: str) -> str:
        quoted = re.match(r'^\s*"([^"]+)"', file_path)
        path = quoted or re.match(r'^\s*(.+?\.(?:exe|dll))(?=\s|$)', file_path, re.IGNORECASE)
        if not path:
            return "NIEZNANY (Brak pliku)"
        clean_path = Path(os.path.expandvars(path[1]))
        if not clean_path.is_absolute() or not clean_path.is_file():
            return "NIEZNANY (Brak pliku)"
        try:
            environment = dict(os.environ, CONTEXT_MASTER_VERIFY_FILE=str(clean_path))
            executable = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            res = subprocess.run(
                [str(executable), "-NoProfile", "-NonInteractive", "-Command",
                 "(Get-AuthenticodeSignature -LiteralPath $env:CONTEXT_MASTER_VERIFY_FILE).Status"],
                env=environment, capture_output=True, text=True, check=True, timeout=8,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            status = res.stdout.strip()
            if status == "Valid": return "ZAUFANY (Podpisany)"
            if status == "HashMismatch": return "ZMODYFIKOWANY! (Błąd skrótu)"
            return "NIEPODPISANY"
        except (OSError, subprocess.SubprocessError):
            return "NIEZNANY (Brak weryfikacji)"

    def _quarantine_entry(self, registry_path, hive_name="HKCR"):
        self.backup_directory.mkdir(parents=True, exist_ok=True)
        name = registry_path.rsplit("\\", 1)[-1]
        name = "".join(char if char.isalnum() or char in "-_" else "_" for char in name)[:80]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        destination = self.backup_directory / f"Kwarantanna_{name}_{timestamp}.reg"
        with tempfile.TemporaryDirectory(prefix="ContextMasterBackup-") as directory:
            exported = Path(directory) / "backup.reg"
            subprocess.run(["reg", "export", rf"{hive_name}\{registry_path}", str(exported)],
                           creationflags=subprocess.CREATE_NO_WINDOW, capture_output=True, check=True)
            payload = exported.read_bytes()
        if not payload.startswith(codecs.BOM_UTF16_LE):
            raise ValueError("Format wyeksportowanej kopii rejestru jest nieprawidłowy.")
        checksum = hashlib.sha256(payload).hexdigest()
        header = f"; SHA256:{checksum}\r\n".encode("utf-16-le")
        destination.write_bytes(codecs.BOM_UTF16_LE + header + payload[2:])
        return destination

    @staticmethod
    def _backup_payload(filepath):
        encoded = Path(filepath).read_bytes()
        header, delimiter, registry_text = encoded.decode("utf-16").partition("\n")
        if not delimiter or not header.startswith("; SHA256:"):
            raise ValueError("W kopii brakuje sumy kontrolnej SHA-256.")
        payload = codecs.BOM_UTF16_LE + registry_text.encode("utf-16-le")
        if hashlib.sha256(payload).hexdigest() != header.removeprefix("; SHA256:").strip():
            raise ValueError("Suma kontrolna kopii nie zgadza się.")
        return payload

    def restore_quarantine_entry(self, filepath: str) -> tuple:
        try:
            payload = self._backup_payload(filepath)
            with tempfile.TemporaryDirectory(prefix="ContextMasterRestore-") as directory:
                imported = Path(directory) / "backup.reg"
                imported.write_bytes(payload)
                subprocess.run(["reg", "import", str(imported)], creationflags=subprocess.CREATE_NO_WINDOW,
                               capture_output=True, check=True)
            return True, f"Przywrócono wpis z {Path(filepath).name}."
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return False, f"Nie udało się przywrócić kopii. {exc}"

    @staticmethod
    def _registration_location(entry):
        source = entry.get("Source") or ""
        hive_name, _, path = source.partition("\\")
        aliases = {
            "HKEY_CURRENT_USER": (winreg.HKEY_CURRENT_USER, "HKCU"),
            "HKEY_LOCAL_MACHINE": (winreg.HKEY_LOCAL_MACHINE, "HKLM"),
        }
        key_path = path.casefold()
        static = entry.get("Kind") == "Polecenie rejestru" and "\\shell\\" in key_path
        handler = entry.get("Kind") == "Rozszerzenie klasyczne" and re.search(
            r"\\shellex\\-?contextmenuhandlers\\[^\\]+$", key_path
        )
        if hive_name not in aliases or not key_path.startswith("software\\classes\\") or not (static or handler):
            raise ValueError("Tego źródła nie można edytować jako klucza rejestru.")
        root, short_hive = aliases[hive_name]
        return root, short_hive, path, static

    def edit_registration(self, action, entry):
        if action not in {"toggle", "enable", "disable", "remove"}:
            return False, "Tego źródła nie można edytować jako klucza rejestru."
        try:
            root, short_hive, path, static = self._registration_location(entry)
            if action == "remove":
                backup = self._quarantine_entry(path, short_hive)
                try:
                    self._delete_reg_key(root, path)
                except OSError as exc:
                    _, result = self.restore_quarantine_entry(backup)
                    return False, f"Nie udało się usunąć wpisu. {exc} {result}"
                return True, f"Usunięto wpis. Kopia {backup.name}."
            if static:
                exists, blocked_elsewhere = False, False
                with winreg.OpenKey(root, path) as key:
                    for index in range(winreg.QueryInfoKey(key)[1]):
                        name, _, _ = winreg.EnumValue(key, index)
                        exists |= name.casefold() == "legacydisable"
                        blocked_elsewhere |= name.casefold() == "programmaticaccessonly"
                if blocked_elsewhere or entry.get("State") == "Zablokowany (CLSID)":
                    return False, "Widoczność wpisu zależy od osobnego ustawienia Windows."
                if (action == "enable" and not exists) or (action == "disable" and exists):
                    return True, "Wpis ma już wybrany stan."
                backup = self._quarantine_entry(path, short_hive)
                with winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE) as key:
                    if exists:
                        winreg.DeleteValue(key, "LegacyDisable")
                    else:
                        winreg.SetValueEx(key, "LegacyDisable", 0, winreg.REG_SZ, "")
                return True, f"{'Włączono' if exists else 'Wyłączono'} wpis. Kopia {backup.name}."

            parent, tech_name = path.rsplit("\\", 1)
            if entry.get("State") == "Zablokowany (CLSID)":
                return False, "Rozszerzenie jest zablokowane przez listę CLSID."
            branch, parent_name = parent.rsplit("\\", 1)
            disabled = parent_name.startswith("-")
            if (action == "enable" and not disabled) or (action == "disable" and disabled):
                return True, "Wpis ma już wybrany stan."
            partner = "ContextMenuHandlers" if disabled else "-ContextMenuHandlers"
            destination = rf"{branch}\{partner}\{tech_name}"
            try:
                with winreg.OpenKey(root, destination):
                    return False, "W miejscu docelowym istnieje już wpis."
            except FileNotFoundError:
                pass
            backup = self._quarantine_entry(path, short_hive)
            try:
                self._copy_reg_key(root, path, destination)
            except OSError:
                try:
                    self._delete_reg_key(root, destination)
                except OSError:
                    pass
                raise
            try:
                self._delete_reg_key(root, path)
            except OSError as exc:
                restored, result = self.restore_quarantine_entry(backup)
                if restored:
                    self._delete_reg_key(root, destination)
                return False, f"Nie udało się przenieść wpisu. {exc} {result}"
            return True, f"{'Włączono' if disabled else 'Wyłączono'} rozszerzenie. Kopia {backup.name}."
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return False, str(exc)

    def read_command(self, entry):
        root, _, path, static = self._registration_location(entry)
        if not static:
            raise ValueError("Wybrany wpis nie jest poleceniem rejestru.")
        with winreg.OpenKey(root, path) as key:
            try:
                icon, _ = winreg.QueryValueEx(key, "Icon")
            except FileNotFoundError:
                icon = ""
            admin = any(winreg.EnumValue(key, index)[0].casefold() == "hasluashield"
                        for index in range(winreg.QueryInfoKey(key)[1]))
        with winreg.OpenKey(root, rf"{path}\command") as key:
            command, kind = winreg.QueryValueEx(key, "")
            if not isinstance(command, str) or not command or kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                raise ValueError("Wybrany wpis nie ma edytowalnego polecenia.")
        return command, icon, admin

    def update_command(self, entry, name, command, icon, admin):
        try:
            root, hive, path, _ = self._registration_location(entry)
            self.read_command(entry)
            backup = self._quarantine_entry(path, hive)
            access = winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE
            with winreg.OpenKey(root, path, 0, access) as key, winreg.OpenKey(root, rf"{path}\command", 0, access) as command_key:
                previous_command, kind = winreg.QueryValueEx(command_key, "")
                mutations = (
                    (key, "MUIVerb", self._read_value(key, "MUIVerb"), (name, winreg.REG_SZ)),
                    (key, "Icon", self._read_value(key, "Icon"), (icon, winreg.REG_SZ) if icon else None),
                    (key, "HasLUAShield", self._read_value(key, "HasLUAShield"), ("", winreg.REG_SZ) if admin else None),
                    (command_key, "", (previous_command, kind), (command, kind)),
                )
                written = []
                try:
                    for handle, field, previous, value in mutations:
                        if previous != value:
                            self._set_value(handle, field, value)
                            written.append((handle, field, previous))
                except OSError as exc:
                    try:
                        for handle, field, previous in reversed(written):
                            self._set_value(handle, field, previous)
                    except OSError:
                        return False, f"Nie udało się cofnąć części zmian. Kopia {backup.name}."
                    return False, f"Nie udało się zapisać polecenia. {exc}"
            return True, f"Zmieniono polecenie. Kopia {backup.name}."
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return False, str(exc)

    @staticmethod
    def _read_value(key, name):
        try:
            return winreg.QueryValueEx(key, name)
        except FileNotFoundError:
            return None

    @staticmethod
    def _set_value(key, name, value):
        if value is None:
            winreg.DeleteValue(key, name)
        else:
            data, kind = value
            winreg.SetValueEx(key, name, 0, kind, data)

    def _copy_reg_key(self, root, source, destination):
        with winreg.OpenKey(root, source) as old, winreg.CreateKey(root, destination) as new:
            children, values, _ = winreg.QueryInfoKey(old)
            for index in range(values):
                name, value, kind = winreg.EnumValue(old, index)
                winreg.SetValueEx(new, name, 0, kind, value)
            for index in range(children):
                child = winreg.EnumKey(old, index)
                self._copy_reg_key(root, rf"{source}\{child}", rf"{destination}\{child}")

    def _delete_reg_key(self, root, path):
        with winreg.OpenKey(root, path, 0, winreg.KEY_ALL_ACCESS) as key:
            for _ in range(winreg.QueryInfoKey(key)[0]):
                self._delete_reg_key(root, rf"{path}\{winreg.EnumKey(key, 0)}")
        winreg.DeleteKey(root, path)

    def generate_reg_string(self, name: str, target: str, command: str, icon: str = "", admin: bool = False, group: str = "") -> str:
        def quote(value):
            return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

        path = rf"HKEY_CURRENT_USER\Software\Classes\{self._get_target_path(target)}"
        reg = ["Windows Registry Editor Version 5.00"]
        icon_line = f'"Icon"={quote(icon)}'
        if group:
            group_path = rf"{path}\{group.replace(' ', '_')}"
            reg.extend([f"\n[{group_path}]", f'"MUIVerb"={quote(group)}', '"SubCommands"=""'])
            if icon:
                reg.append(icon_line)
            path = rf"{group_path}\shell"
        entry = rf"{path}\{name}"
        reg.extend([f"\n[{entry}]", f'"MUIVerb"={quote(name)}'])
        if icon:
            reg.append(icon_line)
        if admin:
            reg.append('"HasLUAShield"=""')
        reg.extend([f"\n[{entry}\\command]", f'@={quote(command)}'])
        return "\n".join(reg)

