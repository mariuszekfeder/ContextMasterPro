import ctypes
import os
import re
import sys
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QTimer
from PySide6.QtGui import QColor, QIcon, QPalette, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QFileDialog,
    QFormLayout, QFrame, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget,
    QMainWindow, QMessageBox, QPushButton, QSplitter, QStackedWidget,
    QTableWidgetItem, QTextEdit, QTreeView, QVBoxLayout, QWidget,
)

from ContextAdvancedCore import ContextAdvancedCore
from ContextHelpers import ContextHelpers
from ContextUIComponents import SONICLAB_STYLESHEET, AppPathsScannerThread, AppScannerDialog, EventConsole
from MenuEntryEditor import MenuEntryEditor
from MenuWorkspace import MenuWorkspace
from PorownywarkaBridge import APP_DIRECTORY, DATA, FROZEN, RESOURCE_DIRECTORY, extension_for
from RegistryPage import NAMES, RegistryPage, action_name


class SignatureWorker(QThread):
    def __init__(self, core, target, parent):
        super().__init__(parent)
        self.core, self.target = core, target
        self.result = ""

    def run(self):
        self.result = self.core.verify_file_trust(self.target)


class ContextManagerApp(QMainWindow):
    MENU, OBSERVATIONS, REGISTRY, EDITOR, CHANGES, BACKUPS = range(6)
    TITLES = ("Menu PPM", "Katalog obserwacji", "Rejestr menu", "Edytor wpisów", "Zmiany", "Kopie rejestru")
    DESCRIPTIONS = (
        "Bieżący odczyt menu z Eksploratora lub pulpitu",
        "Akcje zebrane w poprzednich odczytach",
        "Wpisy Windows, ich źródła i stan",
        "Dodawanie i edytowanie poleceń w menu Windows",
        "Porównania i historia zmian rejestracji",
        "Sprawdzanie i przywracanie zapisanych wpisów",
    )

    def __init__(self, start_monitor=True):
        super().__init__()
        self.core = ContextAdvancedCore()
        self.editor = MenuEntryEditor()
        self.created_entries = []
        self.editing_entry = None
        self.pending_extension = None
        self.signature_worker = None
        self.app_scanner = None
        self.setWindowTitle("Context Master Pro")
        self.setMinimumSize(1010, 670)
        self.resize(1320, 825)
        self.setStyleSheet(SONICLAB_STYLESHEET)
        self.setAcceptDrops(True)
        self._build_window()
        if start_monitor:
            QTimer.singleShot(0, self.menu_workspace.start)

    @staticmethod
    def button(text, callback, primary=False):
        button = QPushButton(text)
        if primary:
            button.setObjectName("Primary")
        button.clicked.connect(callback)
        return button

    def _build_window(self):
        root = QWidget()
        root.setObjectName("AppSurface")
        self.setCentralWidget(root)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        sidebar_frame = QFrame(objectName="Navigation")
        sidebar_frame.setFixedWidth(220)
        sidebar_layout = QVBoxLayout(sidebar_frame)
        sidebar_layout.setContentsMargins(15, 20, 15, 16)
        sidebar_layout.setSpacing(14)
        title = QLabel("Context Master", objectName="BrandTitle")
        sidebar_layout.addWidget(title)
        self.sidebar = QListWidget(objectName="Sidebar")
        self.sidebar.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.sidebar.addItems(list(self.TITLES))
        self.sidebar.currentRowChanged.connect(self._change_view)
        sidebar_layout.addWidget(self.sidebar, 1)
        self.is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        self.admin_button = self.button("Tryb administratora", self._elevate_privileges)
        self.admin_button.setObjectName("NavigationButton")
        if self.is_admin:
            self.admin_button.setText("Administrator aktywny")
            self.admin_button.setEnabled(False)
        sidebar_layout.addWidget(self.admin_button)
        layout.addWidget(sidebar_frame)

        content = QWidget(objectName="Content")
        main = QVBoxLayout(content)
        main.setContentsMargins(24, 19, 24, 12)
        main.setSpacing(10)
        self.heading = QLabel(objectName="PageTitle")
        self.description = QLabel(objectName="PageDescription", wordWrap=True)
        main.addWidget(self.heading)
        main.addWidget(self.description)
        self.stack = QStackedWidget()
        main.addWidget(self.stack, 1)
        self.console = EventConsole(DATA / "audit_log.txt")
        main.addWidget(self.console)
        layout.addWidget(content, 1)

        self.menu_workspace = MenuWorkspace()
        self.menu_workspace.registry_changed.connect(self._registry_changed)
        self.menu_workspace.snapshot_ready.connect(self.registry_snapshot)
        self.menu_workspace.capture_finished.connect(self._drain_scans)
        self.menu_workspace.find_in_registry.connect(self._reveal_registry)
        self.menu_workspace.check_in_menu.connect(self._check_menu_item)
        self.registry = RegistryPage(is_admin=self.is_admin)
        self.menu_workspace.observed_source = self.registry.find_observed_source
        self.menu_workspace.observation_scan_requested.connect(self._ensure_observation_scope)
        self.menu_workspace.observation_edit_requested.connect(self._edit_registry_entry)
        self.registry.scan_requested.connect(self._request_scan)
        self.registry.inspect_requested.connect(self._choose_file_to_inspect)
        self.registry.edit_requested.connect(self._edit_registry_entry)
        self.registry.verify_requested.connect(self._verify_registration)
        self.registry.check_menu_requested.connect(self._check_menu_item)
        self.editor_page = self._build_editor()
        self.backup_page = self._build_backups()
        for page in (self.menu_workspace, self.registry, self.editor_page, self.backup_page):
            self.stack.addWidget(page)
        self.sidebar.setCurrentRow(self.MENU)

    def _change_view(self, index):
        if not 0 <= index < len(self.TITLES):
            return
        self.heading.setText(self.TITLES[index])
        self.description.setText(self.DESCRIPTIONS[index])
        if index in (self.MENU, self.OBSERVATIONS, self.CHANGES):
            self.stack.setCurrentWidget(self.menu_workspace)
            self.menu_workspace.setCurrentIndex({self.MENU: 0, self.OBSERVATIONS: 1, self.CHANGES: 2}[index])
            if index == self.OBSERVATIONS:
                self.menu_workspace.load_observations()
            if index == self.CHANGES:
                self.sidebar.item(self.CHANGES).setText("Zmiany")
        elif index == self.REGISTRY:
            self.stack.setCurrentWidget(self.registry)
        elif index == self.EDITOR:
            self.stack.setCurrentWidget(self.editor_page)
        elif index == self.BACKUPS:
            self.stack.setCurrentWidget(self.backup_page)
            self._load_backups()

    def _registry_changed(self):
        if self.sidebar.currentRow() != self.CHANGES:
            self.sidebar.item(self.CHANGES).setText("Zmiany • nowe")
            self.statusBar().showMessage("Wykryto zmiany w rejestracjach menu.", 8000)

    def registry_snapshot(self, snapshot):
        self.registry.update_snapshot(snapshot)
        if self.sidebar.currentRow() == self.OBSERVATIONS:
            self.menu_workspace.show_observations()

    def _ensure_observation_scope(self, extension):
        worker = self.menu_workspace.worker
        if extension not in self.registry.snapshots and (not worker or worker.extension != extension):
            self._request_scan(extension)

    def _request_scan(self, extension):
        if self.menu_workspace.worker:
            self.pending_extension = extension
            self.registry.status.setText("Odczyt w kolejce.")
            return
        self.registry.status.setText("Odczytuję rejestracje menu…")

        def finished(snapshot, error):
            if error:
                self.registry.status.setText(f"Odczyt nie powiódł się. {error}")
            elif not extension:
                self.menu_workspace.accept_live(snapshot, None)

        self.menu_workspace.capture(extension, finished)

    def _drain_scans(self):
        if self.pending_extension is not None and not self.menu_workspace.worker:
            extension, self.pending_extension = self.pending_extension, None
            self._request_scan(extension)

    def _reveal_registry(self, name, source, group):
        self.sidebar.setCurrentRow(self.REGISTRY)
        self.registry.reveal(name, source, group)

    def _check_menu_item(self, name):
        self.sidebar.setCurrentRow(self.MENU)
        self.menu_workspace.expect_menu_item(name)

    def _choose_file_to_inspect(self):
        path, _ = QFileDialog.getOpenFileName(self, "Wybierz plik do audytu")
        if path:
            self._inspect_path(Path(path))

    def _inspect_path(self, path):
        self.sidebar.setCurrentRow(self.REGISTRY)
        if path.is_dir():
            self.registry.category.setCurrentText("Foldery")
        elif path.suffix:
            self.registry.inspect_extension(extension_for(path.suffix))
        else:
            self.registry.category.setCurrentText("Wszystkie pliki")

    def dragEnterEvent(self, event):
        if any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()

    def dropEvent(self, event):
        path = next((Path(url.toLocalFile()) for url in event.mimeData().urls() if url.isLocalFile()), None)
        if not path:
            return
        if self.sidebar.currentRow() == self.EDITOR and path.suffix.lower() in (".exe", ".bat", ".cmd", ".py"):
            self._use_application(path.stem, str(path), str(path))
        else:
            self._inspect_path(path)
        event.acceptProposedAction()

    def _build_editor(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        toolbar = QHBoxLayout()
        templates = QComboBox()
        templates.addItems(["Wybierz szablon", *ContextHelpers.TRICKS])
        templates.currentTextChanged.connect(self._apply_template)
        toolbar.addWidget(templates)
        toolbar.addWidget(self.button("Zainstalowane aplikacje", self._scan_apps))
        toolbar.addWidget(self.button("Folder Wyślij do", ContextHelpers.open_sendto_folder))
        toolbar.addStretch()
        toolbar.addWidget(self.button("Nowy wpis", self._new_entry))
        layout.addLayout(toolbar)

        split = QSplitter()
        form_panel = QFrame(objectName="Panel")
        form_layout = QVBoxLayout(form_panel)
        form_layout.setContentsMargins(18, 16, 18, 16)
        form_layout.addWidget(QLabel("Polecenie w menu", objectName="SectionTitle"))
        form = QFormLayout()
        form.setVerticalSpacing(12)
        self.name_input = QLineEdit(placeholderText="np. Otwórz w edytorze")
        self.cmd_input = QLineEdit(placeholderText='np. notepad.exe "%1"')
        self.group_input = QLineEdit(placeholderText="Nazwa opcjonalnego podmenu")
        self.icon_input = QLineEdit(placeholderText="Plik ikony lub ścieżka i indeks")
        self.target_combo = QComboBox()
        self.target_combo.setEditable(True)
        self.target_combo.setInsertPolicy(QComboBox.NoInsert)
        self.target_combo.addItems(list(self.core.TARGET_MAP))
        self.admin_cb = QCheckBox("Pokaż tarczę UAC")
        form.addRow("Nazwa", self.name_input)
        form.addRow("Miejsce w menu", self.target_combo)
        form.addRow("Podmenu", self.group_input)
        command = QHBoxLayout()
        command.addWidget(self.cmd_input, 1)
        command.addWidget(self.button("Przeglądaj", self._pick_exe))
        form.addRow("Polecenie", command)
        icons = QHBoxLayout()
        icons.addWidget(self.icon_input, 1)
        icons.addWidget(self.button("Wybierz", self._pick_icon))
        form.addRow("Ikona", icons)
        form.addRow("", self.admin_cb)
        form_layout.addLayout(form)
        self.editor_status = QLabel(wordWrap=True, objectName="StatusCard")
        form_layout.addWidget(self.editor_status)
        form_layout.addStretch()
        split.addWidget(form_panel)

        preview_panel = QFrame(objectName="Panel")
        preview = QVBoxLayout(preview_panel)
        preview.setContentsMargins(18, 16, 18, 16)
        preview.addWidget(QLabel("Układ polecenia", objectName="SectionTitle"))
        self.tree_view = QTreeView()
        self.tree_view.setHeaderHidden(True)
        self.tree_view.setMaximumHeight(157)
        self.tree_model = QStandardItemModel()
        self.tree_view.setModel(self.tree_model)
        preview.addWidget(self.tree_view)
        preview.addWidget(QLabel("Podgląd pliku .reg", objectName="SectionTitle"))
        self.reg_display = QTextEdit(readOnly=True, objectName="RegDisplay")
        self.reg_display.setLineWrapMode(QTextEdit.NoWrap)
        preview.addWidget(self.reg_display, 1)
        split.addWidget(preview_panel)
        split.setSizes([650, 400])
        layout.addWidget(split, 1)

        actions = QHBoxLayout()
        self.btn_export = self.button("Eksportuj .reg", self._export_reg)
        self.btn_undo = self.button("Cofnij dodanie", self._undo_creation)
        self.btn_deploy = self.button("Dodaj wpis", self._deploy, primary=True)
        self.btn_undo.setEnabled(False)
        actions.addStretch()
        for button in (self.btn_export, self.btn_undo, self.btn_deploy):
            actions.addWidget(button)
        layout.addLayout(actions)
        for field in (self.name_input, self.cmd_input, self.group_input, self.icon_input):
            field.textChanged.connect(self._refresh_editor)
        self.target_combo.currentTextChanged.connect(self._refresh_editor)
        self.admin_cb.toggled.connect(self._refresh_editor)
        self._refresh_editor()
        return page

    def _draft(self):
        name, target = self.name_input.text().strip(), self.target_combo.currentText().strip()
        command, icon, group = self.cmd_input.text().strip(), self.icon_input.text().strip(), self.group_input.text().strip()
        if target.startswith("."):
            target = extension_for(target)
        elif target not in self.core.TARGET_MAP and not self.editing_entry:
            raise ValueError("Wybierz miejsce w menu lub podaj rozszerzenie z kropką.")
        self.editor.validate_segment(name, "Nazwa wpisu")
        if group:
            self.editor.validate_segment(group, "Nazwa podmenu")
        valid, message = self.core.validate_command_syntax(command)
        if not valid:
            raise ValueError(message)
        return name, target, command, icon, self.admin_cb.isChecked(), group

    def _refresh_editor(self, *_):
        self.tree_model.clear()
        node = QStandardItem(self.target_combo.currentText())
        node.setEditable(False)
        self.tree_model.appendRow(node)
        for value in (self.group_input.text().strip(), self.name_input.text().strip()):
            if value:
                child = QStandardItem(value)
                child.setEditable(False)
                node.appendRow(child)
                node = child
        self.tree_view.expandAll()
        try:
            draft = self._draft()
        except ValueError as exc:
            self.editor_status.setText(str(exc) if self.name_input.text() else "Podaj nazwę wpisu i polecenie.")
            self.reg_display.clear()
            self.btn_export.setEnabled(False)
            self.btn_deploy.setEnabled(False)
            return
        if self.editing_entry:
            self.editor_status.setText(f"Edycja istniejącego wpisu • {self.editing_entry['Source']}")
            self.reg_display.setPlainText(f"{self.editing_entry['Source']}\n\nNazwa: {draft[0]}\nPolecenie: {draft[2]}")
        else:
            _, message = self.core.validate_command_syntax(draft[2])
            self.editor_status.setText(message)
            self.reg_display.setPlainText(self.core.generate_reg_string(*draft))
        self.btn_export.setEnabled(not self.editing_entry)
        self.btn_deploy.setEnabled(True)

    def _new_entry(self):
        self.editing_entry = None
        self.target_combo.setEnabled(True)
        self.group_input.setEnabled(True)
        self.btn_deploy.setText("Dodaj wpis")
        for field in (self.name_input, self.cmd_input, self.group_input, self.icon_input):
            field.clear()
        self.admin_cb.setChecked(False)
        self.target_combo.setCurrentIndex(0)
        self._refresh_editor()

    def _open_existing_entry(self, entry):
        try:
            command, icon, admin = self.core.read_command(entry)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Edytor", str(exc))
            return
        self.editing_entry = entry
        self.name_input.setText(action_name(entry))
        self.cmd_input.setText(command)
        self.icon_input.setText(icon)
        self.admin_cb.setChecked(admin)
        self.group_input.clear()
        scope = entry.get("Scope") or ""
        self.target_combo.setEditText(NAMES.get(scope.casefold(), scope))
        self.target_combo.setEnabled(False)
        self.group_input.setEnabled(False)
        self.btn_deploy.setText("Zapisz zmiany")
        self.sidebar.setCurrentRow(self.EDITOR)
        self._refresh_editor()

    def _apply_template(self, name):
        if name in ContextHelpers.TRICKS:
            self.name_input.setText(name)
            self.cmd_input.setText(ContextHelpers.TRICKS[name])
            self.group_input.clear()
            self.icon_input.clear()

    def _use_application(self, name, executable, icon):
        self.name_input.setText(name)
        self.cmd_input.setText(f'"{executable}" "%1"')
        self.icon_input.setText(icon)

    def _pick_exe(self):
        file, _ = QFileDialog.getOpenFileName(self, "Wybierz aplikację", "", "Programy (*.exe *.cmd *.bat *.py);;Wszystkie pliki (*.*)")
        if file:
            self._use_application(self.name_input.text() or Path(file).stem, file, file)

    def _pick_icon(self):
        file, _ = QFileDialog.getOpenFileName(self, "Wybierz plik z ikoną", "", "Ikony i biblioteki (*.ico *.exe *.dll)")
        if file:
            if Path(file).suffix.lower() != ".ico":
                index, ok = QInputDialog.getInt(self, "Indeks ikony", "Indeks", 0, -65535, 65535)
                if not ok:
                    return
                file = f"{file},{index}"
            self.icon_input.setText(file)

    def _scan_apps(self):
        if self.app_scanner:
            return
        self.app_scanner = AppPathsScannerThread()
        self.app_scanner.scan_finished.connect(self._show_apps)
        self.app_scanner.finished.connect(self._finish_app_scan)
        self.app_scanner.start()
        self.statusBar().showMessage("Odczytuję listę aplikacji…")

    def _show_apps(self, apps):
        if not apps:
            self.statusBar().showMessage("Nie znaleziono aplikacji.", 5000)
            return
        dialog = AppScannerDialog(apps, self)
        if dialog.exec() == QDialog.Accepted and dialog.selected_app:
            item = apps[dialog.selected_app]
            self._use_application(dialog.selected_app, item["exe"], item["icon"])

    def _finish_app_scan(self):
        self.app_scanner.deleteLater()
        self.app_scanner = None

    def _export_reg(self):
        file, _ = QFileDialog.getSaveFileName(self, "Eksportuj plik .reg", "Menu.reg", "Rejestr Windows (*.reg)")
        if file:
            try:
                Path(file).write_text(self.reg_display.toPlainText(), encoding="utf-16")
            except OSError as exc:
                QMessageBox.warning(self, "Eksport", str(exc))

    def _deploy(self):
        try:
            name, target, command, icon, admin, group = self._draft()
        except ValueError as exc:
            self.editor_status.setText(str(exc))
            return
        if self.editing_entry:
            entry = self.editing_entry
            extension = self._entry_extension(entry)
            self._record_edit("Edycja polecenia", extension,
                              lambda: self.core.update_command(entry, name, command, icon, admin))
            return
        extension = target if target.startswith(".") else ""

        def apply_entry():
            receipt = self.editor.create(self.core._get_target_path(target), name, command, icon, admin, group)
            self.created_entries.append((extension, receipt))
            self.btn_undo.setEnabled(True)
            return True, f"Dodano „{name}” dla bieżącego użytkownika."

        self._record_edit("Dodanie wpisu", extension, apply_entry)

    def _undo_creation(self):
        if not self.created_entries:
            return
        extension, receipt = self.created_entries[-1]
        name = receipt.values["MUIVerb"]
        if QMessageBox.question(self, "Cofnij dodanie", f"Cofnąć dodanie wpisu „{name}”?") != QMessageBox.Yes:
            return

        def undo():
            self.editor.undo(receipt)
            self.created_entries.pop()
            self.btn_undo.setEnabled(bool(self.created_entries))
            return True, f"Cofnięto dodanie „{name}”."

        self._record_edit("Cofnięcie dodania", extension, undo)

    def _record_edit(self, label, extension, action):
        self.sidebar.setCurrentRow(self.CHANGES)

        def done(ok, message):
            self.console.log("REJESTR" if ok else "BŁĄD", message)

        self.menu_workspace.run_edit(label, extension, action, done)

    def _edit_registry_entry(self, action, item, extension=None):
        if action == "edit":
            self._open_existing_entry(item)
            return
        name, source = action_name(item), item["Source"]
        observed_action = item.get("ObservedHandlerAction")
        if observed_action:
            verb = {"remove": "Usunąć", "enable": "Włączyć", "disable": "Wyłączyć"}[action]
            message = (f"„{observed_action}” pochodzi z rozszerzenia „{name}”.\n"
                       f"{verb} to rozszerzenie wraz ze wszystkimi jego akcjami po wykonaniu kopii?\n\n{source}")
            if QMessageBox.question(self, "Zmiana rozszerzenia menu", message) != QMessageBox.Yes:
                return
        elif action == "remove":
            if QMessageBox.question(self, "Usunięcie wpisu", f"Usunąć „{name}” po wykonaniu kopii?\n\n{source}") != QMessageBox.Yes:
                return
        if extension is None:
            extension = self._entry_extension(item)
        label = {"remove": "Usunięcie wpisu", "enable": "Włączenie wpisu", "disable": "Wyłączenie wpisu"}[action]
        self._record_edit(label, extension, lambda: self.core.edit_registration(action, item))

    def _entry_extension(self, item):
        match = re.search(r"\\SystemFileAssociations\\(\.[^\\]+)\\", item.get("Source", ""), re.I)
        return extension_for(match[1]) if match else self.registry.extension_value()

    def _verify_registration(self, item):
        if self.signature_worker:
            return
        worker = self.signature_worker = SignatureWorker(self.core, item["Target"], self)
        worker.finished.connect(self._show_signature)
        worker.start()
        self.statusBar().showMessage("Sprawdzam podpis wskazanego pliku…")

    def _show_signature(self):
        self.statusBar().showMessage(self.signature_worker.result, 10000)
        self.signature_worker.deleteLater()
        self.signature_worker = None

    def _build_backups(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        self.backup_status = QLabel(wordWrap=True)
        layout.addWidget(self.backup_status)
        self.q_table = MenuWorkspace.table(("Kopia", "Data", "Folder"))
        self.q_table.setColumnWidth(0, 380)
        self.q_table.setColumnWidth(1, 150)
        layout.addWidget(self.q_table, 1)
        buttons = QHBoxLayout()
        buttons.addWidget(self.button("Odśwież", self._load_backups))
        buttons.addStretch()
        buttons.addWidget(self.button("Sprawdź kopię", self._verify_backup))
        buttons.addWidget(self.button("Przywróć wpis", self._restore_backup, primary=True))
        layout.addLayout(buttons)
        return page

    def _load_backups(self):
        original = Path(os.environ.get("CONTEXT_MASTER_ORIGINAL", r"C:\Programy\Menu Kontekstowe")) / "Backups"
        paths = {self.core.backup_directory.resolve(), original.resolve()}
        copies = sorted((file for directory in paths for file in directory.glob("*.reg")),
                        key=lambda file: file.stat().st_mtime, reverse=True)
        self.q_table.setRowCount(len(copies))
        for row, path in enumerate(copies):
            item = QTableWidgetItem(path.name)
            item.setData(Qt.UserRole, str(path))
            self.q_table.setItem(row, 0, item)
            date = datetime.fromtimestamp(path.stat().st_mtime).strftime("%d.%m.%Y %H:%M")
            self.q_table.setItem(row, 1, QTableWidgetItem(date))
            self.q_table.setItem(row, 2, QTableWidgetItem(str(path.parent)))
        if copies:
            self.q_table.selectRow(0)
        self.backup_status.setText(f"Dostępne kopie: {len(copies)}")

    def _selected_backup(self):
        item = self.q_table.item(self.q_table.currentRow(), 0)
        return Path(item.data(Qt.UserRole)) if item else None

    def _verify_backup(self):
        file = self._selected_backup()
        if file:
            try:
                self.core._backup_payload(file)
                self.backup_status.setText(f"Zgodna suma kontrolna • {file.name}")
            except (OSError, ValueError) as exc:
                self.backup_status.setText(f"Kopia nie przeszła weryfikacji. {exc}")

    def _restore_backup(self):
        file = self._selected_backup()
        if not file or QMessageBox.question(self, "Przywracanie", f"Przywrócić wpis z kopii „{file.name}”?") != QMessageBox.Yes:
            return
        try:
            registry = self.core._backup_payload(file).decode("utf-16")
        except (OSError, ValueError) as exc:
            self.backup_status.setText(str(exc))
            return
        match = re.search(r"\\SystemFileAssociations\\(\.[^\\]+)\\", registry, re.I)
        extension = extension_for(match[1]) if match else ""
        self._record_edit("Przywrócenie kopii", extension, lambda: self.core.restore_quarantine_entry(file))

    def _elevate_privileges(self):
        if not self.is_admin:
            arguments = None if FROZEN else f'"{Path(__file__).resolve()}"'
            previous_restart = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
            if FROZEN:
                os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
            try:
                result = ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", sys.executable, arguments, str(APP_DIRECTORY), 1,
                )
            finally:
                if FROZEN and previous_restart is None:
                    os.environ.pop("PYINSTALLER_RESET_ENVIRONMENT", None)
                elif FROZEN:
                    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = previous_restart
            if result > 32:
                self.close()

    def closeEvent(self, event):
        if self.menu_workspace.worker or self.signature_worker or self.app_scanner:
            self.statusBar().showMessage("Poczekaj na zakończenie trwającej operacji.")
            event.ignore()
            return
        self.menu_workspace.stop()
        event.accept()


def configure_appearance(app):
    app.setStyle("Fusion")
    palette = QPalette()
    for role, value in (
        (QPalette.Window, "#f2f5fa"), (QPalette.Base, "#ffffff"),
        (QPalette.AlternateBase, "#f7f9fc"), (QPalette.Button, "#ffffff"),
        (QPalette.Text, "#19283f"), (QPalette.WindowText, "#19283f"),
        (QPalette.ButtonText, "#19283f"), (QPalette.Highlight, "#2162ab"),
        (QPalette.HighlightedText, "#ffffff"),
    ):
        palette.setColor(role, QColor(value))
    app.setPalette(palette)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setWindowIcon(QIcon(str(RESOURCE_DIRECTORY / "ContextMasterPro.ico")))
    configure_appearance(app)
    win = ContextManagerApp()
    win.show()
    sys.exit(app.exec())

