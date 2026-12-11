import ctypes
import ntpath
import os
import re
import winreg
from dataclasses import dataclass
from functools import lru_cache

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QSplitter, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
)
from PorownywarkaBridge import extension_for


SCOPES = {
    "Wszystkie wpisy": None,
    "Wszystkie pliki": ("*",),
    "Foldery": ("directory", "folder"),
    "Tło folderu": ("directory\\background",),
    "Pulpit": ("desktopbackground",),
    "Dyski": ("drive",),
    "Wszystkie obiekty": ("allfilesystemobjects",),
    "Ten komputer": ("clsid\\{20d04fe0-3aea-1069-a2d8-08002b30309d}",),
    "Kosz systemowy": ("clsid\\{645ff040-5081-101b-9f08-00aa002f954e}",),
    "Biblioteki": ("libraryfolder", "clsid\\{031e4825-7b94-4dc3-b131-e946b44c8dd5}"),
}
NAMES = {scope: name for name, scopes in SCOPES.items() if scopes for scope in scopes}
REGISTRY_SOURCE = re.compile(r"^HKEY_(?:CURRENT_USER|LOCAL_MACHINE)\\Software\\Classes\\", re.IGNORECASE)
DISABLED_VALUE = re.compile(r"^LegacyDisable\s*=", re.MULTILINE | re.IGNORECASE)
HIDDEN_VALUE = re.compile(r"^ProgrammaticAccessOnly\s*=", re.MULTILINE | re.IGNORECASE)
TARGET_FILE = re.compile(r'^\s*(?:"([^"]+\.(?:exe|dll))"|([^"]+?\.(?:exe|dll))(?=\s|$))', re.IGNORECASE)
HANDLER_LABELS = {
    ("anotepad++64", "nppshell.dll"): ("Edytuj w Notepad++",),
    ("brumenuhandler", "bruhere64.dll"): ("Bulk Rename Here", "Bulk Rename Selected Items"),
    ("ezcd", "ezcd64.dll"): ("EZ CD Audio Converter",),
    ("teracopy", "context.dll"): ("TeraCopy...",),
    ("glarysoft malwarehunter", "mhcontexthandlerx64.dll"): ("Skanuj za pomocą Glarysoft Malware Hunter",),
    ("epp", "shellext.dll"): ("Skanuj przy użyciu programu Microsoft Defender...",),
    ("iconpackager", "shellext64.dll"): ("Change Icon",),
    ("rushellext", "ruext.dll"): ("Odinstaluj przez Revo Uninstaller Pro",),
    ("copyaspathmenu", "shell32.dll"): ("Kopiuj jako ścieżkę",),
    ("sendto", "shell32.dll"): ("Wyślij do",),
    ("modernsharing", "ntshrui.dll"): ("Udostępnij",),
    ("library location", "shell32.dll"): ("Umieść w bibliotece",),
    ("pintostartscreen", "appresolver.dll"): ("Przypnij do ekranu startowego",),
    ("{596ab062-b4d2-4215-9f74-e9109b0a8153}", "twext.dll"): ("Przywróć poprzednie wersje",),
}
EXPLORER_COMMANDS = ("Wytnij", "Kopiuj", "Wklej", "Utwórz skrót", "Usuń", "Zmień nazwę", "Właściwości")


def action_name(entry):
    return entry.get("DisplayName") or entry.get("Name") or ""


def name_key(text):
    return text.replace("…", "...").strip().casefold()


def handler_labels(entry):
    if entry.get("Kind") not in ("Rozszerzenie klasyczne", "Polecenie rejestru"):
        return ()
    key = (entry.get("Source") or "").rsplit("\\", 1)[-1].casefold()
    library = ntpath.basename((entry.get("Target") or "").strip(' "')).casefold()
    return HANDLER_LABELS.get((key, library), ())


def entry_names(entry):
    return {name_key(name) for name in (action_name(entry), entry.get("Name") or "", *handler_labels(entry)) if name}


@dataclass(frozen=True)
class EntryOptions:
    state: str
    toggle: str = ""
    removal: str = "Brak wskazanego wpisu"
    can_remove: bool = False
    detail: str = ""
    uncertain: bool = False
    origin: str = ""


@lru_cache(maxsize=1)
def protection_api():
    try:
        sfc = ctypes.WinDLL("sfc.dll", winmode=0x800)
        key = sfc.SfcIsKeyProtected
        key.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint)
        key.restype = ctypes.c_int
        file = sfc.SfcIsFileProtected
        file.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p)
        file.restype = ctypes.c_int
        return key, file
    except (AttributeError, OSError):
        return None


@lru_cache(maxsize=2048)
def protected_registry_key(source):
    hive, _, path = source.partition("\\")
    root = {"HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE, "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER}.get(hive.upper())
    api = protection_api()
    return bool(root is not None and path and api and api[0](ctypes.c_int32(root).value, path, 0))


@lru_cache(maxsize=512)
def target_origin(target):
    match = TARGET_FILE.match(target)
    if not match:
        return "", ""
    path = ntpath.normpath(ntpath.expandvars(match[1] or match[2]))
    drive, tail = ntpath.splitdrive(path)
    if len(drive) != 2 or not tail.startswith("\\"):
        return "", ""
    system_root = os.environ.get("SystemRoot")
    if system_root:
        windows = ntpath.normcase(ntpath.normpath(system_root)) + "\\"
        if ntpath.normcase(path).startswith(windows):
            api = protection_api()
            return ("Składnik Windows", path) if api and api[1](None, path) else ("Plik w folderze Windows", path)
    return "Program zewnętrzny", path


def registration_origin(entry):
    if not entry:
        return "", ""
    if protected_registry_key(entry.get("Source") or ""):
        return "Klucz chroniony przez Windows", "Windows chroni bezpośrednio ten klucz rejestru."
    return target_origin(entry.get("Target") or "")


def registration_options(entry, is_admin=False):
    source = entry.get("Source") or ""
    kind, state = entry.get("Kind"), entry.get("State") or ""
    details = entry.get("Details") or ""
    disabled = state == "Wyłączony" or bool(DISABLED_VALUE.search(details))
    hidden = bool(HIDDEN_VALUE.search(details))
    if state == "Zablokowany (CLSID)" or hidden:
        status = "Ukryty przez Windows" if state != "Zablokowany (CLSID)" else state
    elif disabled:
        status = "Wyłączony"
    elif state == "Zarejestrowano":
        status = "Tylko z Shift" if entry.get("ShiftOnly") else "Włączony w rejestrze"
    else:
        status = state or "Nieznany"
    writable = bool(REGISTRY_SOURCE.match(source) and kind in ("Polecenie rejestru", "Rozszerzenie klasyczne"))
    if not writable:
        return EntryOptions(status, removal="Usuwanie niedostępne dla tego źródła")
    if protected_registry_key(source):
        return EntryOptions(status, removal="Klucz chroniony przez Windows")
    if source.upper().startswith("HKEY_LOCAL_MACHINE\\") and not is_admin:
        return EntryOptions(status, removal="Wymaga trybu administratora")
    toggle = ""
    if disabled and not hidden and state != "Zablokowany (CLSID)":
        toggle = "Włącz wpis"
    elif state == "Zarejestrowano" and not hidden:
        toggle = "Wyłącz wpis"
    return EntryOptions(status, toggle, "Można usunąć z kopią", True)


class RegistryPage(QWidget):
    scan_requested = Signal(str)
    inspect_requested = Signal()
    edit_requested = Signal(str, dict)
    verify_requested = Signal(dict)
    check_menu_requested = Signal(str)

    def __init__(self, parent=None, *, is_admin=False):
        super().__init__(parent)
        self.is_admin = is_admin
        self.snapshots = {}
        self.names_by_scope = {}
        self.link_name = ""
        self.link_source = ""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        filters = QHBoxLayout()
        self.category = QComboBox()
        self.category.addItems([*SCOPES, "Według rozszerzenia"])
        self.extension = QComboBox()
        self.extension.setEditable(True)
        self.extension.setInsertPolicy(QComboBox.NoInsert)
        self.extension.addItem("")
        self.extension.setMinimumWidth(94)
        self.extension.setMaximumWidth(145)
        self.extension.hide()
        self.search = QLineEdit(placeholderText="Szukaj nazwy, polecenia lub źródła")
        for widget in (self.category, self.extension, self.search):
            filters.addWidget(widget)
        inspect = QPushButton("Wybierz plik")
        inspect.clicked.connect(self.inspect_requested.emit)
        filters.addWidget(inspect)
        refresh = QPushButton("Odśwież")
        refresh.clicked.connect(self.request_scan)
        filters.addWidget(refresh)
        layout.addLayout(filters)
        self.status = QLabel("Czekam na pierwszy odczyt rejestracji.", wordWrap=True)
        layout.addWidget(self.status)

        split = QSplitter(Qt.Vertical)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(("Nazwa w rejestrze", "Kategoria", "Stan", "Typ"))
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 315)
        self.table.setColumnWidth(1, 150)
        self.table.setColumnWidth(2, 145)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setAlternatingRowColors(True)
        split.addWidget(self.table)
        self.details = QTextEdit(readOnly=True, placeholderText="Zaznacz wpis, aby zobaczyć jego źródło i polecenie.")
        split.addWidget(self.details)
        split.setSizes([480, 145])
        layout.addWidget(split, 1)

        actions = QHBoxLayout()
        self.open_menu = QPushButton("Sprawdź w menu PPM")
        self.open_menu.clicked.connect(self._open_menu)
        self.verify = QPushButton("Sprawdź podpis")
        self.verify.clicked.connect(lambda: self._emit_entry(self.verify_requested))
        self.edit = QPushButton("Edytuj polecenie")
        self.edit.clicked.connect(lambda: self._emit_entry(self.edit_requested, "edit"))
        self.toggle = QPushButton("Włącz / wyłącz")
        self.toggle.clicked.connect(self._toggle_entry)
        self.remove = QPushButton("Usuń z kopią")
        self.remove.clicked.connect(lambda: self._emit_entry(self.edit_requested, "remove"))
        for button in (self.open_menu, self.edit, self.verify, self.toggle, self.remove):
            actions.addWidget(button)
        actions.addStretch()
        layout.addLayout(actions)
        self.table.currentCellChanged.connect(self.show_entry)
        self.category.currentTextChanged.connect(self._category_changed)
        self.extension.activated.connect(lambda _: self.request_scan())
        self.extension.lineEdit().returnPressed.connect(self.request_scan)
        self.search.textChanged.connect(self._search_changed)
        self.show_entry()

    def selected_entry(self):
        item = self.table.item(self.table.currentRow(), 0)
        return item.data(Qt.UserRole) if item else None

    def _emit_entry(self, signal, *args):
        entry = self.selected_entry()
        if entry:
            signal.emit(*args, entry)

    def _open_menu(self):
        entry = self.selected_entry()
        if entry:
            self.check_menu_requested.emit(action_name(entry))

    def _toggle_entry(self):
        entry = self.selected_entry()
        if entry:
            title = registration_options(entry, self.is_admin).toggle
            if title:
                self.edit_requested.emit("enable" if title == "Włącz wpis" else "disable", entry)

    def _category_changed(self, *_):
        self.link_source = self.link_name = ""
        self.extension.setVisible(self.category.currentText() == "Według rozszerzenia")
        self.render()
        if self.extension_value() and not self.snapshots.get(self.extension_value()):
            self.request_scan()

    def _search_changed(self, *_):
        self.link_source = self.link_name = ""
        self.render()

    def extension_value(self):
        if self.category.currentText() != "Według rozszerzenia":
            return ""
        try:
            return extension_for(self.extension.currentText())
        except ValueError:
            return ""

    def request_scan(self):
        self.scan_requested.emit(self.extension_value())

    def inspect_extension(self, extension):
        self.category.setCurrentText("Według rozszerzenia")
        self.extension.setEditText(extension)
        self.render()
        if extension not in self.snapshots:
            self.request_scan()

    def reveal(self, name, source="", group=""):
        extension = group.removeprefix("Pliki ") if group.startswith("Pliki .") else ""
        match = re.search(r"\\SystemFileAssociations\\(\.[^\\]+)\\", source, re.I)
        if match:
            extension = match[1].lower()
        self.category.setCurrentText("Według rozszerzenia" if extension else "Wszystkie wpisy")
        if extension:
            self.extension.setEditText(extension)
        self.search.setText(name)
        self.link_name, self.link_source = name, source
        self.render()
        if extension and extension not in self.snapshots:
            self.request_scan()

    def _index_snapshot(self, extension, snapshot):
        self.snapshots[extension] = snapshot
        names = {}
        for entry in snapshot["Entries"]:
            for name in entry_names(entry):
                names.setdefault(name, []).append(entry)
        self.names_by_scope[extension] = names

    def update_snapshot(self, snapshot):
        extension = snapshot.get("Extension") or ""
        self._index_snapshot(extension, snapshot)
        if not extension:
            for suffix, cached in list(self.snapshots.items()):
                if suffix:
                    scopes = {scope.casefold() for scope in cached.get("FileTypeScopes", [])}
                    specific = [item for item in cached["Entries"] if item.get("Scope", "").casefold() in scopes]
                    self._index_snapshot(suffix, dict(cached, Entries=snapshot["Entries"] + specific))
        file_types = snapshot.get("FileTypes") or []
        if file_types != [self.extension.itemText(index) for index in range(1, self.extension.count())]:
            value = self.extension.currentText()
            self.extension.blockSignals(True)
            self.extension.clear()
            self.extension.addItems(["", *file_types])
            self.extension.setEditText(value)
            self.extension.blockSignals(False)
        if not extension or extension == self.extension_value():
            self.render()

    def find_observed_source(self, name, group, parents=()):
        if group and group.startswith("Foldery – "):
            group = "Foldery"
        if not group or group in ("Wszystkie kategorie", "Nierozpoznane menu", "Wiele elementów"):
            return None, EntryOptions("Nieznany kontekst", removal="Wybierz kategorię lub odszukaj wpis", uncertain=True)
        extension = group.removeprefix("Pliki ") if group.startswith("Pliki .") else ""
        names = self.names_by_scope.get(extension)
        if names is None:
            return None, EntryOptions("Oczekuje na odczyt rejestru")
        if group == "Pliki" or extension:
            accepted = {"*", "allfilesystemobjects"}
            accepted.update(scope.casefold() for scope in self.snapshots[extension].get("FileTypeScopes", []))
        else:
            accepted = set(SCOPES.get(group) or ())
            if group == "Foldery":
                accepted.update(("allfilesystemobjects",))
        parent_source = ""
        if parents:
            parent, _ = self.find_observed_source(parents[-1], group, parents[:-1])
            if parent:
                parent_source = (parent.get("Source") or "").casefold()
        candidates = []
        for entry in names.get(name_key(name), []):
            if entry.get("Scope", "").casefold() not in accepted:
                continue
            if parents:
                source = (entry.get("Source") or "").casefold()
                if not parent_source or not entry.get("Nested") or source.rsplit("\\", 2)[0] != parent_source:
                    continue
            elif entry.get("Nested"):
                continue
            candidates.append(entry)
        if not candidates:
            if parents:
                return None, EntryOptions(
                    "Pozycja podmenu", removal="Źródło nieustalone", uncertain=True,
                    detail="Nie znaleziono osobnego wpisu pod tym podmenu w rejestrze. Pozycję może tworzyć rozszerzenie aplikacji.",
                )
            if name in EXPLORER_COMMANDS and (group == "Pliki" or extension or group in ("Foldery", "Dyski", "Kosz systemowy", "Pulpit")):
                return None, EntryOptions(
                    "Polecenie Eksploratora", removal="Brak osobnego wpisu", origin="Składnik Windows",
                    detail="To standardowe polecenie Eksploratora. Program nie wykrył osobnego wpisu, którym można je wyłączyć.",
                )
            return None, EntryOptions(
                "Źródło jeszcze nieustalone", removal="Wyszukaj w rejestrze", uncertain=True,
                detail="Program widział tę akcję w menu PPM, ale nie znalazł odpowiadającego jej wpisu rejestru. "
                       "Akcja może pochodzić z Windows lub być dodawana przez aplikację przy otwarciu menu.",
            )
        if len(candidates) != 1:
            origins = {registration_origin(candidate)[0] for candidate in candidates}
            origin = origins.pop() if len(origins) == 1 else ""
            return None, EntryOptions("Kilka pasujących wpisów", removal="Wybierz źródło w rejestrze", uncertain=True,
                                      detail="W rejestrze jest kilka pasujących wpisów. Przejdź do rejestru, aby wybrać konkretny wpis.",
                                      origin=origin)
        entry = candidates[0]
        if name_key(name) in {name_key(label) for label in handler_labels(entry)}:
            entry = dict(entry, ObservedHandlerAction=name)
        return entry, registration_options(entry, self.is_admin)

    def render(self):
        current = self.selected_entry()
        selected = current.get("Id") if current else None
        category = self.category.currentText()
        extension = self.extension_value()
        snapshot = self.snapshots.get(extension)
        self.table.setRowCount(0)
        if category == "Według rozszerzenia" and not extension:
            self.status.setText("Wybierz rozszerzenie z listy albo przeciągnij plik.")
            self.show_entry()
            return
        if not snapshot:
            self.status.setText("Odczyt rejestracji jeszcze się nie zakończył.")
            self.show_entry()
            return
        scopes = snapshot.get("FileTypeScopes", []) if extension else SCOPES.get(category)
        allowed = {item.casefold() for item in scopes} if scopes is not None and not (self.link_name or self.link_source) else None
        query = name_key(self.search.text())
        rows = []
        for entry in snapshot["Entries"]:
            scope = entry.get("Scope") or ""
            if allowed is not None and scope.casefold() not in allowed:
                continue
            if self.link_source:
                if entry.get("Source", "").casefold() != self.link_source.casefold():
                    continue
            elif self.link_name:
                if name_key(self.link_name) not in entry_names(entry):
                    continue
            elif query and not any(query in name_key(value or "") for value in (action_name(entry), entry.get("Target"), entry.get("Source"))):
                continue
            rows.append(entry)
        rows.sort(key=lambda item: (name_key(action_name(item)), item.get("Source", "")))
        self.table.setRowCount(len(rows))
        position = 0
        for index, entry in enumerate(rows):
            scope = entry.get("Scope") or ""
            state = registration_options(entry, self.is_admin).state
            for column, value in enumerate((action_name(entry), NAMES.get(scope.casefold(), scope), state, entry.get("Kind"))):
                cell = QTableWidgetItem(str(value or ""))
                if column == 0:
                    cell.setData(Qt.UserRole, entry)
                self.table.setItem(index, column, cell)
            if entry.get("Id") == selected:
                position = index
        if rows:
            self.table.selectRow(position)
        if self.link_name and not rows:
            text = (f"Nie znaleziono wpisu dla „{self.link_name}”. "
                    "W polu wyszukiwania spróbuj nazwy programu lub jego pliku, np. Notepad++.")
        else:
            text = f"Wpisy: {len(rows)}   |   Uwagi skanu: {len(snapshot.get('Warnings') or [])}"
        self.status.setText(text)
        self.show_entry()

    def show_entry(self, *_):
        item = self.selected_entry()
        options = registration_options(item, self.is_admin) if item else EntryOptions("")
        self.open_menu.setEnabled(item is not None)
        self.verify.setEnabled(bool(item and item.get("Target")))
        self.edit.setEnabled(bool(options.can_remove and item.get("Kind") == "Polecenie rejestru" and
                                  item.get("Target") and "[command]" in (item.get("Details") or "")))
        self.toggle.setText(options.toggle or "Włącz / wyłącz")
        self.toggle.setEnabled(bool(options.toggle))
        self.remove.setEnabled(options.can_remove)
        self.remove.setToolTip(options.removal)
        if not item:
            self.details.clear()
            return
        self.details.setPlainText("\n".join(filter(None, (
            action_name(item),
            item.get("Source"),
            item.get("Target"),
            item.get("Details"),
        ))))
