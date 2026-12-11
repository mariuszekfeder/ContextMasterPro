import re
import winreg
from dataclasses import dataclass


@dataclass(frozen=True)
class CreatedEntry:
    path: str
    values: dict
    command: str
    group_path: str
    group_values: dict


class MenuEntryEditor:
    def __init__(self, registry=winreg):
        self.registry = registry
        self.root = registry.HKEY_CURRENT_USER

    def _exists(self, path, hive=None):
        try:
            with self.registry.OpenKey(self.root if hive is None else hive, path):
                return True
        except FileNotFoundError:
            return False

    def _write(self, path, values):
        with self.registry.CreateKey(self.root, path) as key:
            for name, value in values.items():
                self.registry.SetValueEx(key, name, 0, self.registry.REG_SZ, value)

    def _inspect(self, path):
        with self.registry.OpenKey(self.root, path) as key:
            children, count, _ = self.registry.QueryInfoKey(key)
            values = {}
            for index in range(count):
                name, value, kind = self.registry.EnumValue(key, index)
                if kind != self.registry.REG_SZ:
                    return children, None
                values[name] = value
            return children, values

    @staticmethod
    def validate_segment(value, field):
        if not value or re.search(r'[\\\[\]\x00-\x1f]', value) or value in {".", ".."}:
            raise ValueError(f"{field} zawiera niedozwoloną nazwę.")
        return value

    def create(self, base, name, command, icon="", admin=False, group=""):
        name = self.validate_segment(name.strip(), "Nazwa wpisu")
        if not command.strip():
            raise ValueError("Polecenie jest puste.")
        stem = f"Software\\Classes\\{base}"
        group_path = ""
        group_values = {}
        if group.strip():
            group_key = self.validate_segment(group.strip().replace(" ", "_"), "Nazwa podmenu")
            group_path = f"{stem}\\{group_key}"
            if self._exists(group_path):
                _, registered_values = self._inspect(group_path)
                if not registered_values or registered_values.get("SubCommands") != "":
                    raise ValueError("Wybrana nazwa jest już używana przez inne polecenie lub podmenu.")
            elif self._exists(f"{base}\\{group_key}", self.registry.HKEY_CLASSES_ROOT):
                raise ValueError("Podmenu o tej nazwie jest już zarejestrowane w systemie.")
            else:
                group_values = {"MUIVerb": group.strip(), "SubCommands": ""}
                if icon:
                    group_values["Icon"] = icon
            relative = f"{base}\\{group_key}\\shell\\{name}"
        else:
            relative = f"{base}\\{name}"
        path = f"Software\\Classes\\{relative}"
        if self._exists(path) or self._exists(relative, self.registry.HKEY_CLASSES_ROOT):
            raise ValueError("W tym miejscu istnieje już wpis o tej nazwie.")

        values = {"MUIVerb": name}
        if icon:
            values["Icon"] = icon
        if admin:
            values["HasLUAShield"] = ""
        try:
            if group_values:
                self._write(group_path, group_values)
            self._write(path, values)
            self._write(f"{path}\\command", {"": command})
        except OSError:
            for key in (f"{path}\\command", path):
                if self._exists(key):
                    self.registry.DeleteKey(self.root, key)
            if group_values and self._exists(group_path):
                self._remove_empty_group(group_path, group_values)
            raise
        return CreatedEntry(path, values, command, group_path, group_values)

    def _remove_empty_group(self, path, values):
        children, current = self._inspect(path)
        if current == values:
            branch = f"{path}\\shell"
            if children == 1 and self._exists(branch) and self._inspect(branch) == (0, {}):
                self.registry.DeleteKey(self.root, branch)
                children = 0
            if children == 0:
                self.registry.DeleteKey(self.root, path)

    def undo(self, entry):
        path = entry.path
        if (self._inspect(path) != (1, entry.values)
                or self._inspect(f"{path}\\command") != (0, {"": entry.command})):
            raise ValueError("Wpis zmienił się od chwili utworzenia. Cofnięcie zostało wstrzymane.")
        self.registry.DeleteKey(self.root, f"{path}\\command")
        try:
            self.registry.DeleteKey(self.root, path)
        except OSError:
            self._write(f"{path}\\command", {"": entry.command})
            raise
        if entry.group_values and self._exists(entry.group_path):
            self._remove_empty_group(entry.group_path, entry.group_values)
