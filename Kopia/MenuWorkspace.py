import base64
import binascii
import json
import os
import uuid
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QMessageBox, QPushButton, QScrollArea, QSplitter,
    QStackedWidget, QTableWidget, QTableWidgetItem, QTextEdit, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from PorownywarkaBridge import (
    DATA, OBSERVATIONS, OBSERVATION_SCANS, SNAPSHOTS, MenuStream, SnapshotWorker, append_history, compare_snapshots,
    extension_for, read_history, read_snapshot, read_monitor_state, save_monitor_state,
)
from RegistryPage import EntryOptions, registration_origin


OBSERVATION_COLORS = {
    "windows": ("#19457b", "#e7f0ff"),
    "app": ("#5b3787", "#f0e9fb"),
    "allowed": ("#155434", "#e4f5ea"),
    "review": ("#734100", "#fff1d5"),
    "unavailable": ("#4d5969", "#edf0f4"),
}


class MenuWorkspace(QStackedWidget):
    registry_changed = Signal()
    snapshot_ready = Signal(dict)
    capture_finished = Signal()
    find_in_registry = Signal(str, str, str)
    check_in_menu = Signal(str)
    menu_received = Signal(dict)
    observation_scan_requested = Signal(str)
    observation_edit_requested = Signal(str, dict, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.callback = None
        self.baselines = {}
        self.live = None
        self.saved_live = None
        self.latest_menus = {}
        self.observations = []
        self.saved_scans = {}
        self.scan_offset = 0
        self.scan_file_id = None
        self.scan_filter = None
        self.expanded_observations = set()
        self.observed_source = lambda _name, _group, _parents=(): (None, EntryOptions("Oczekuje na odczyt rejestru"))
        self.history, errors = read_history()
        self.pending_history = []
        self._menu_page()
        self._observations_page()
        self._changes_page()
        self.load_observations()
        self.refresh_history()
        if errors:
            self.operation_status.setText(errors[0])

        self.monitor = MenuStream(self)
        self.monitor.message.connect(self.handle_menu_message)
        self.timer = QTimer(self, interval=25000)
        self.timer.timeout.connect(self.poll)

    def start(self):
        self.monitor.start()
        self.timer.start()
        self.poll()

    def stop(self):
        self.timer.stop()
        self.monitor.stop()
        self.flush_history()

    @staticmethod
    def table(headers, parent=None):
        table = QTableWidget(0, len(headers), parent)
        table.setHorizontalHeaderLabels(headers)
        table.horizontalHeader().setStretchLastSection(True)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setSelectionMode(QAbstractItemView.SingleSelection)
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        return table

    @staticmethod
    def fill(table, rows):
        table.clearContents()
        table.setRowCount(len(rows))
        for index, row in enumerate(rows):
            for column, value in enumerate(row):
                table.setItem(index, column, QTableWidgetItem(str(value or "")))

    @staticmethod
    def timestamp(value):
        if not value:
            return ""
        try:
            return datetime.fromisoformat(value).astimezone().strftime("%d.%m.%Y %H:%M:%S")
        except ValueError:
            return value

    def _menu_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        toolbar = QHBoxLayout()
        self.menu_choice = QComboBox()
        self.menu_choice.addItem("Ostatnie menu")
        self.menu_choice.currentTextChanged.connect(self.show_menu)
        toolbar.addWidget(self.menu_choice)
        toolbar.addStretch()
        self.menu_registry_button = QPushButton("Znajdź w rejestrze")
        self.menu_registry_button.setEnabled(False)
        self.menu_registry_button.clicked.connect(self.open_menu_registration)
        toolbar.addWidget(self.menu_registry_button)
        layout.addLayout(toolbar)
        self.menu_status = QLabel("Uruchamianie odczytu menu PPM…", wordWrap=True)
        layout.addWidget(self.menu_status)
        self.menu_check_status = QLabel(wordWrap=True)
        self.menu_check_status.setObjectName("StatusCard")
        self.menu_check_status.hide()
        layout.addWidget(self.menu_check_status)
        self.expected_item = None
        split = QSplitter()
        self.menu_content = QStackedWidget()
        empty = QLabel("Kliknij prawym przyciskiem plik, folder albo puste miejsce na pulpicie.", alignment=Qt.AlignCenter)
        empty.setObjectName("EmptyMenuCanvas")
        self.menu_content.addWidget(empty)
        self.menu_names = QTreeWidget()
        self.menu_names.setHeaderHidden(True)
        self.menu_names.currentItemChanged.connect(
            lambda *args: self.menu_registry_button.setEnabled(self.menu_names.currentItem() is not None)
        )
        self.menu_names.itemDoubleClicked.connect(self.menu_item_double_clicked)
        self.menu_content.addWidget(self.menu_names)
        split.addWidget(self.menu_content)
        self.image = QLabel()
        self.image.setObjectName("MenuPreview")
        self.image_scroll = QScrollArea()
        self.image_scroll.setWidget(self.image)
        self.image_scroll.hide()
        split.addWidget(self.image_scroll)
        split.setSizes([480, 480])
        layout.addWidget(split, 1)
        self.addWidget(page)

    def _observations_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        toolbar = QHBoxLayout()
        self.observation_group = QComboBox()
        self.observation_group.currentTextChanged.connect(self.show_observations)
        toolbar.addWidget(self.observation_group)
        self.last_observation = QCheckBox("Odczyt w kolejności menu")
        self.last_observation.setChecked(True)
        self.last_observation.toggled.connect(self.show_observations)
        toolbar.addWidget(self.last_observation)
        self.scan_picker = QComboBox()
        self.scan_picker.setMinimumContentsLength(20)
        self.scan_picker.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.scan_picker.currentIndexChanged.connect(self.show_observations)
        toolbar.addWidget(self.scan_picker)
        toolbar.addStretch()
        self.observation_registry_button = QPushButton("Znajdź w rejestrze")
        self.observation_registry_button.setEnabled(False)
        self.observation_registry_button.clicked.connect(self.open_observation_registration)
        toolbar.addWidget(self.observation_registry_button)
        layout.addLayout(toolbar)
        self.observation_status = QLabel(wordWrap=True)
        layout.addWidget(self.observation_status)
        self.observation_table = self.table(("Akcja", "Stan i pochodzenie", "Usuwanie", "Odczyt", "Maks. w menu"))
        self.observation_table.horizontalHeader().setStretchLastSection(False)
        header = self.observation_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setResizeContentsPrecision(-1)
        self.observation_table.verticalHeader().setMinimumSectionSize(8)
        self.observation_table.currentCellChanged.connect(self.update_observation_buttons)
        self.observation_table.cellClicked.connect(self.observation_cell_clicked)
        self.observation_table.cellDoubleClicked.connect(self.observation_cell_double_clicked)
        layout.addWidget(self.observation_table, 1)
        legend = QLabel(wordWrap=True)
        legend.setText(" &nbsp; ".join(
            f'<span style="color:{OBSERVATION_COLORS[key][0]};background-color:{OBSERVATION_COLORS[key][1]}"> &nbsp;{label}&nbsp; </span>'
            for key, label in (("windows", "Windows"), ("app", "Program zewnętrzny"),
                               ("allowed", "Można usunąć wpis"), ("review", "Do sprawdzenia"),
                               ("unavailable", "Wyłączone lub niedostępne"))
        ))
        layout.addWidget(legend)
        actions = QHBoxLayout()
        self.submenu_button = QPushButton("Rozwiń podmenu")
        self.submenu_button.clicked.connect(self.toggle_observation_submenu)
        actions.addWidget(self.submenu_button)
        actions.addStretch()
        self.observation_toggle = QPushButton("Włącz / wyłącz")
        self.observation_toggle.clicked.connect(lambda: self.edit_observed("toggle"))
        actions.addWidget(self.observation_toggle)
        self.observation_remove = QPushButton("Usuń z kopią")
        self.observation_remove.clicked.connect(lambda: self.edit_observed("remove"))
        actions.addWidget(self.observation_remove)
        layout.addLayout(actions)
        self.update_observation_buttons()
        self.addWidget(page)

    def _changes_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        buttons = QHBoxLayout()
        self.scope = QLineEdit(placeholderText="Rozszerzenie (opcjonalne)")
        self.scope.setMaximumWidth(185)
        buttons.addWidget(self.scope)
        self.capture_buttons = []
        tips = {
            self.save_snapshot: "Zapisz bieżący stan rejestracji menu do pliku JSON.",
            self.choose_baseline: "Wskaż starszy plik do porównania z bieżącym stanem.",
            self.compare_now: "Odczytaj Windows i porównaj z wybraną bazą lub stanem z początku sesji.",
            self.compare_files: "Porównaj dwa zapisane stany bez odczytu Windows.",
        }
        for text, callback in (
            ("Zapisz stan", self.save_snapshot),
            ("Wybierz zapis bazowy", self.choose_baseline),
            ("Porównaj z teraz", self.compare_now),
            ("Porównaj dwa pliki", self.compare_files),
        ):
            button = QPushButton(text)
            button.clicked.connect(callback)
            buttons.addWidget(button)
            button.setToolTip(tips[callback])
            if callback in (self.save_snapshot, self.compare_now):
                self.capture_buttons.append(button)
        buttons.addStretch()
        layout.addLayout(buttons)
        self.scan_status = QLabel("Trwa odczyt rejestracji menu w Windows…")
        self.scan_status.hide()
        layout.addWidget(self.scan_status)
        self.operation_status = QLabel("Czekam na pierwszy odczyt rejestracji menu.", wordWrap=True)
        layout.addWidget(self.operation_status)
        self.history_picker = QComboBox()
        self.history_picker.setPlaceholderText("Wybierz zapis z historii")
        self.manual_result = None
        self.history_picker.currentIndexChanged.connect(self.select_batch)
        history_bar = QHBoxLayout()
        history_bar.addWidget(self.history_picker, 1)
        self.latest_button = QPushButton("Pokaż ostatnie zmiany")
        self.latest_button.clicked.connect(lambda: self.history_picker.setCurrentIndex(0))
        history_bar.addWidget(self.latest_button)
        layout.addLayout(history_bar)
        self.change_status = QLabel("Brak zapisanych zmian.", wordWrap=True)
        layout.addWidget(self.change_status)
        self.changes_table = self.table(("Zmiana", "Nazwa", "Źródło"))
        self.changes_table.setColumnWidth(1, 355)
        self.changes_table.currentCellChanged.connect(self.show_entry)
        layout.addWidget(self.changes_table, 3)
        actions = QHBoxLayout()
        actions.addStretch()
        self.change_registry_button = QPushButton("Pokaż źródło w rejestrze")
        self.change_registry_button.setEnabled(False)
        self.change_registry_button.clicked.connect(self.open_change_registration)
        actions.addWidget(self.change_registry_button)
        self.change_menu_button = QPushButton("Sprawdź w menu PPM")
        self.change_menu_button.setEnabled(False)
        self.change_menu_button.clicked.connect(self.check_change_in_menu)
        actions.addWidget(self.change_menu_button)
        layout.addLayout(actions)
        self.details = QTextEdit(readOnly=True)
        layout.addWidget(self.details, 2)
        self.addWidget(page)
        self.displayed_changes = []
        self.displayed_extension = ""

    def handle_menu_message(self, message):
        event = message.get("Type")
        if event == "Menu":
            group = message["Group"]
            self.latest_menus["Ostatnie menu"] = self.latest_menus[group] = message
            if self.menu_choice.findText(group) < 0:
                self.menu_choice.addItem(group)
            self.show_menu()
            self.check_expected_menu_item(message)
            self.menu_received.emit(message)
        elif event == "Observations":
            self.load_observations()
        elif event == "ObservationWarning":
            self.observation_status.setText(f"Błąd zapisu odczytów PPM. {message.get('Message', '')}")
        elif event == "Ready":
            if self.latest_menus:
                self.show_menu()
            else:
                self.menu_status.setText("Monitor działa. Czekam na otwarcie menu w Windows.")
        elif event == "Stopped":
            if not self.menu_status.text().startswith("Błąd"):
                self.menu_status.setText("Odczyt menu zatrzymał się.")
        elif event == "Warning":
            self.menu_status.setText(f"Błąd odczytu menu. {message.get('Message', '')}")

    def open_menu_registration(self, *_):
        item = self.menu_names.currentItem()
        if item:
            selected = self.latest_menus.get(self.menu_choice.currentText(), {})
            self.find_in_registry.emit(item.text(0), "", selected.get("Group", ""))

    def menu_item_double_clicked(self, item, _column):
        if not item.childCount():
            self.open_menu_registration()

    def open_observation_registration(self, *_):
        item = self.selected_observation()
        if item:
            entry, _ = self.observation_source(item)
            self.find_in_registry.emit(item["Name"], entry.get("Source", "") if entry else "", item["Group"])

    def observation_cell_clicked(self, _row, column):
        if column == 0:
            self.toggle_observation_submenu()

    def observation_cell_double_clicked(self, *_):
        selected = self.selected_observation()
        if selected and not selected.get("Submenu"):
            self.open_observation_registration()

    def toggle_observation_submenu(self):
        row = self.selected_observation()
        if not row or not row.get("Submenu"):
            return
        key = row["Path"]
        if key in self.expanded_observations:
            self.expanded_observations.remove(key)
        else:
            self.expanded_observations.add(key)
        self.show_observations()

    def observation_source(self, row):
        if row.get("Depth"):
            parents = tuple(name for _, name in row["Path"][2:-1])
            return self.observed_source(row["Name"], row["Group"], parents)
        if row.get("SubmenuOnly"):
            return None, EntryOptions("Pozycja podmenu", removal="Źródło nieustalone", uncertain=True,
                                      detail="Pozycję odczytano z podmenu. Jej osobny wpis w rejestrze nie został ustalony.")
        return self.observed_source(row["Name"], row["Group"])

    def selected_observation(self):
        cell = self.observation_table.item(self.observation_table.currentRow(), 0)
        return cell.data(Qt.UserRole) if cell else None

    def update_observation_buttons(self, *_):
        selected = self.selected_observation()
        entry, options = self.observation_source(selected) if selected else (None, EntryOptions(""))
        submenu = bool(selected and selected.get("Submenu"))
        self.submenu_button.setEnabled(submenu)
        self.submenu_button.setText("Zwiń podmenu" if submenu and selected["Path"] in self.expanded_observations else "Rozwiń podmenu")
        self.observation_registry_button.setEnabled(selected is not None)
        self.observation_registry_button.setText("Pokaż źródło" if entry else "Znajdź w rejestrze")
        self.observation_toggle.setText(options.toggle or "Włącz / wyłącz")
        self.observation_toggle.setEnabled(bool(entry and options.toggle))
        self.observation_remove.setEnabled(bool(entry and options.can_remove))
        handler = entry and entry.get("ObservedHandlerAction")
        self.observation_toggle.setToolTip("Dotyczy całego rozszerzenia menu." if handler else "")
        self.observation_remove.setToolTip(f"{options.removal}. Dotyczy całego rozszerzenia menu." if handler else options.removal)

    def edit_observed(self, action):
        selected = self.selected_observation()
        if not selected:
            return
        entry, options = self.observation_source(selected)
        if entry and ((action == "toggle" and options.toggle) or (action == "remove" and options.can_remove)):
            group = selected["Group"]
            extension = group.removeprefix("Pliki ") if group.startswith("Pliki .") else ""
            operation = ("enable" if options.toggle == "Włącz wpis" else "disable") if action == "toggle" else action
            self.observation_edit_requested.emit(operation, entry, extension)

    def open_change_registration(self):
        row = self.changes_table.currentRow()
        if 0 <= row < len(self.displayed_changes):
            change = self.displayed_changes[row]
            entry = change["New"] or change["Old"]
            group = f"Pliki {self.displayed_extension}" if self.displayed_extension else ""
            self.find_in_registry.emit(entry.get("DisplayName") or entry["Name"], entry.get("Source", ""), group)

    def check_change_in_menu(self):
        row = self.changes_table.currentRow()
        if 0 <= row < len(self.displayed_changes):
            change = self.displayed_changes[row]
            entry = change["New"] or change["Old"]
            self.check_in_menu.emit(entry.get("DisplayName") or entry["Name"])

    def expect_menu_item(self, name):
        self.expected_item = name
        self.menu_choice.setCurrentIndex(0)
        self.menu_check_status.setText(f"Otwórz odpowiednie menu PPM, aby sprawdzić akcję „{name}”.")
        self.menu_check_status.show()

    def check_expected_menu_item(self, message):
        if self.expected_item and message.get("Items"):
            expected = self.expected_item.replace("…", "...").strip().casefold()
            names = (row["Name"] for row in self.walk_menu(message["Layout"]) if not row.get("Separator")) if message.get("Layout") else message["Items"]
            found = any(item.replace("…", "...").strip().casefold() == expected for item in names)
            result = "jest w odczytanym menu" if found else "nie występuje w tym odczycie"
            self.menu_check_status.setText(f"„{self.expected_item}” {result}.")

    def show_menu(self, *_):
        menu = self.latest_menus.get(self.menu_choice.currentText())
        if not menu:
            return
        names = menu.get("Items") or []
        layout = menu.get("Layout") or [{"Name": name} for name in names]
        action_count = sum(not item.get("Separator") for item in self.walk_menu(layout))
        self.menu_names.clear()
        self.fill_menu_tree(self.menu_names.invisibleRootItem(), layout)
        self.menu_names.expandAll()
        self.menu_content.setCurrentIndex(1 if names else 0)
        pixmap = QPixmap()
        if menu.get("Image"):
            try:
                pixmap.loadFromData(base64.b64decode(menu["Image"]), "PNG")
            except (ValueError, binascii.Error):
                pass
        self.image.setPixmap(pixmap)
        self.image.adjustSize()
        self.image_scroll.setVisible(not pixmap.isNull())
        target = " – " + menu["Name"] if menu.get("Name") else ""
        result = f"Odczytane akcje: {action_count}" if names else (
            "Dostępny obraz menu." if not pixmap.isNull() else "Nie udało się odczytać tego menu."
        )
        source = f"Zapisany odczyt z {self.timestamp(menu['At'])}   |   " if menu.get("At") else ""
        self.menu_status.setText(f"{source}{menu['Group']}{target}   |   {result}")

    @staticmethod
    def walk_menu(layout):
        for item in layout:
            yield item
            yield from MenuWorkspace.walk_menu(item.get("Children") or [])

    @staticmethod
    def fill_menu_tree(parent, layout):
        for row in layout:
            if not row.get("Separator"):
                item = QTreeWidgetItem(parent, [row["Name"]])
                MenuWorkspace.fill_menu_tree(item, row.get("Children") or [])

    def observation_rows(self, layout, group, at, parent, depth=0):
        for position, item in enumerate(layout):
            path = (*parent, (position, item.get("Name")))
            yield {"Name": item.get("Name", ""), "Group": group, "At": at, "Path": path,
                   "Depth": depth, "Submenu": bool(item.get("Submenu")), "Enabled": item.get("Enabled"),
                   "ChildrenAt": item.get("ChildrenAt"),
                   "Separator": bool(item.get("Separator"))}
            if item.get("Submenu") and path in self.expanded_observations:
                children = item.get("Children") or []
                if children:
                    yield from self.observation_rows(children, group, item.get("ChildrenAt") or at, path, depth + 1)
                else:
                    yield {"Notice": "Brak zapisu zawartości. Rozwiń to podmenu w Eksploratorze.", "Depth": depth + 1}

    def load_observations(self):
        self.load_saved_scans()
        try:
            self.observations = json.loads(OBSERVATIONS.read_text(encoding="utf-8-sig"))["Groups"]
        except FileNotFoundError:
            self.observations = []
        except (OSError, ValueError, KeyError) as exc:
            self.observation_status.setText(f"Nie udało się wczytać obserwacji. {exc}")
            return
        selected = self.observation_group.currentText()
        self.observation_group.blockSignals(True)
        self.observation_group.clear()
        groups = {row["Name"] for row in self.observations} | {scan["Group"] for scan in self.saved_scans.values()}
        self.observation_group.addItems(["Wszystkie kategorie", *sorted(groups, key=str.casefold)])
        self.observation_group.setCurrentIndex(max(0, self.observation_group.findText(selected)))
        self.observation_group.blockSignals(False)
        self.show_observations()
        if not self.latest_menus:
            groups = [group for group in self.observations if group.get("LastMenu")]
            if groups:
                latest = max(groups, key=lambda group: group["LastMenu"]["At"])
                menu = latest["LastMenu"]
                self.latest_menus["Ostatnie menu"] = {
                    "Group": latest["Name"], "Name": menu.get("TargetName"), "Items": menu["Items"], "At": menu["At"],
                    "Layout": menu.get("Layout"),
                }
                self.show_menu()

    def load_saved_scans(self):
        try:
            with OBSERVATION_SCANS.open("rb") as stream:
                info = os.fstat(stream.fileno())
                file_id = (info.st_dev, info.st_ino)
                if file_id != self.scan_file_id or info.st_size < self.scan_offset:
                    self.saved_scans.clear()
                    self.scan_offset = 0
                    self.scan_filter = None
                    self.scan_file_id = file_id
                stream.seek(self.scan_offset)
                for line in stream:
                    if not line.endswith(b"\n"):
                        break
                    self.scan_offset += len(line)
                    if not line.strip():
                        continue
                    try:
                        scan = json.loads(line)
                        key = scan["ScanId"]
                        if not scan["Group"] or not scan["At"] or not isinstance(scan["Items"], list):
                            continue
                        previous = self.saved_scans.get(key)
                        if previous is None or (scan["At"] >= previous["At"] and
                                                (scan["Items"] or not previous["Items"])):
                            self.saved_scans[key] = scan
                            self.scan_filter = None
                    except (ValueError, KeyError, TypeError):
                        continue
        except FileNotFoundError:
            if self.saved_scans:
                self.saved_scans.clear()
                self.scan_offset = 0
                self.scan_filter = None
                self.scan_file_id = None
        except OSError as exc:
            self.observation_status.setText(f"Nie udało się odczytać historii PPM. {exc}")

    def refresh_scan_picker(self, category):
        if self.scan_filter != category:
            self.scan_filter = category
            selected = self.scan_picker.currentData()
            self.scan_picker.blockSignals(True)
            self.scan_picker.clear()
            self.scan_picker.addItem("Najnowszy odczyt", None)
            scans = [scan for scan in self.saved_scans.values() if category in ("Wszystkie kategorie", scan["Group"])]
            for scan in sorted(scans, key=lambda item: item["At"], reverse=True):
                context = f" · {scan['Group']}" if category == "Wszystkie kategorie" else ""
                name = f" · {scan['TargetName']}" if scan.get("TargetName") else ""
                status = "" if scan.get("Items") else f" · {scan.get('Status', 'Brak nazw')}"
                self.scan_picker.addItem(f"{self.timestamp(scan['At'])}{context}{name}{status}", scan["ScanId"])
            self.scan_picker.setCurrentIndex(max(0, self.scan_picker.findData(selected)))
            self.scan_picker.blockSignals(False)
        self.scan_picker.setEnabled(self.last_observation.isChecked() and self.scan_picker.count() > 1)

    def show_observations(self, *_):
        category = self.observation_group.currentText()
        self.refresh_scan_picker(category)
        groups = [row for row in self.observations if category in ("Wszystkie kategorie", row["Name"])]
        active_group = category
        rows = []
        menus = [group for group in groups if (group.get("LastMenu") or {}).get("Items")]
        scan = self.saved_scans.get(self.scan_picker.currentData())
        ordered = self.last_observation.isChecked() and bool(scan or menus)
        if ordered:
            group = ({"Name": scan["Group"], "LastMenu": scan, "Actions": []} if scan else
                     max(menus, key=lambda row: row["LastMenu"]["At"]))
            active_group = group["Name"]
            menu = group["LastMenu"]
            menu_rows = menu.get("Layout") or [{"Name": name} for name in menu["Items"]]
            rows = list(self.observation_rows(menu_rows, active_group, menu["At"], (active_group, menu.get("TargetName"))))
            target = f" – {menu['TargetName']}" if menu.get("TargetName") else ""
            visible_names = {item["Name"].casefold() for item in self.walk_menu(menu_rows) if not item.get("Separator")}
            disabled = []
            for action in group["Actions"]:
                name = action["Name"]
                if not action.get("SubmenuOnly") and name.casefold() not in visible_names and self.observed_source(name, active_group)[1].state == "Wyłączony":
                    disabled.append({"Name": name, "Group": active_group, "At": action["LastSeen"]})
            if disabled:
                rows.append({"Section": "Wyłączone wpisy z wcześniejszych odczytów"})
                rows.extend(sorted(disabled, key=lambda row: row["Name"].casefold()))
            status = f"{active_group}{target}   |   Pozycje w menu głównym: {len(menu['Items'])}"
            if scan and not menu["Items"]:
                status += f"\n{scan.get('Status', 'Brak nazw')}. Wykryto menu, ale nie odczytano jego pozycji."
            elif not menu.get("Layout"):
                status += "\nStarszy odczyt zawiera same nazwy. Otwórz ponownie PPM w tej kategorii, aby zapisać układ i strzałki."
            self.observation_status.setText(status)
        else:
            actions = {}
            for group in groups:
                for action in group["Actions"]:
                    name = action["Name"]
                    row = actions.setdefault(name, {"Name": name, "At": "", "Count": 0, "Contexts": set(), "SubmenuOnly": True})
                    row["At"] = max(row["At"], action["LastSeen"])
                    row["Count"] = max(row["Count"], action["MaxOccurrences"])
                    row["Contexts"].add(group["Name"])
                    row["SubmenuOnly"] = row["SubmenuOnly"] and action.get("SubmenuOnly", False)
            rows = sorted(actions.values(), key=lambda row: row["Name"].casefold())
            for row in rows:
                contexts = row.pop("Contexts")
                row["Group"] = next(iter(contexts)) if len(contexts) == 1 else "Wszystkie kategorie"
            status = f"Różne nazwy akcji: {len(rows)}"
            if self.last_observation.isChecked():
                status = ("Brak pełnego odczytu PPM w tej kategorii. Zebrane nazwy poniżej."
                          if rows else "Brak obserwacji w tej kategorii.")
            self.observation_status.setText(status)
        self.render_observations(rows, ordered)
        if self.currentIndex() == 1 and active_group.startswith("Pliki ."):
            self.observation_scan_requested.emit(active_group.removeprefix("Pliki "))

    def render_observations(self, rows, ordered):
        table = self.observation_table
        selected = self.selected_observation()
        position = table.currentRow()
        table.blockSignals(True)
        table.clearSpans()
        table.setRowCount(0)
        table.setRowCount(len(rows))
        table.setColumnHidden(4, ordered)
        first = None
        for index, row in enumerate(rows):
            if row.get("Section") or row.get("Notice"):
                note = row.get("Notice")
                heading = QTableWidgetItem(f"{'    ' * row['Depth']}{note}" if note else row["Section"])
                heading.setFlags(Qt.NoItemFlags)
                font = heading.font()
                font.setBold(True)
                heading.setFont(font)
                table.setSpan(index, 0, 1, table.columnCount())
                table.setItem(index, 0, heading)
                table.setRowHeight(index, 30)
                continue
            if row.get("Separator"):
                line = QFrame()
                line.setFrameShape(QFrame.HLine)
                line.setObjectName("MenuSeparator")
                table.setSpan(index, 0, 1, table.columnCount())
                table.setCellWidget(index, 0, line)
                table.setRowHeight(index, 8)
                continue
            table.setRowHeight(index, 30)
            if first is None:
                first = index
            name = row["Name"]
            entry, options = self.observation_source(row)
            origin, origin_detail = registration_origin(entry)
            origin = origin or options.origin
            state = f"{origin} · {options.state}" if origin else options.state
            removal_tone = "unavailable"
            if options.can_remove:
                removal_tone = "review" if origin and origin != "Program zewnętrzny" else "allowed"
            elif options.uncertain or options.removal == "Wymaga trybu administratora":
                removal_tone = "review"
            state_tone = None
            if origin:
                state_tone = "app" if origin == "Program zewnętrzny" else "windows"
            elif options.uncertain:
                state_tone = "review"
            elif options.state == "Wyłączony":
                state_tone = "unavailable"
            arrow = ("▾ " if row["Path"] in self.expanded_observations else "▸ ") if row.get("Submenu") else ""
            text = f"{'    ' * row.get('Depth', 0)}{arrow}{name}"
            for col, value in enumerate((text, state, options.removal, self.timestamp(row["At"]), row.get("Count"))):
                cell = QTableWidgetItem(str(value) if value is not None else "")
                if col == 0:
                    cell.setData(Qt.UserRole, row)
                    hints = [name]
                    if row.get("Submenu"):
                        hints.append("Kliknij nazwę, aby rozwinąć lub zwinąć podmenu")
                        if row.get("ChildrenAt"):
                            hints.append(f"Zawartość podmenu zapisana {self.timestamp(row['ChildrenAt'])}")
                    if row.get("Enabled") is False:
                        hints.append("Pozycja była wyszarzona w odczytanym menu")
                    if entry:
                        hints.append(entry.get("Source", ""))
                        if entry.get("ObservedHandlerAction"):
                            hints.append("Zmiana tego wpisu dotyczy całego rozszerzenia menu.")
                    cell.setToolTip("\n".join(hints))
                elif col in (1, 2):
                    detail = origin_detail if col == 1 else ""
                    cell.setToolTip("\n".join(filter(None, (cell.text(), detail, options.detail))))
                    tone = state_tone if col == 1 else removal_tone
                    if tone:
                        foreground, background = OBSERVATION_COLORS[tone]
                        cell.setForeground(QColor(foreground))
                        cell.setBackground(QColor(background))
                table.setItem(index, col, cell)
        if first is not None:
            current = table.item(position, 0)
            if selected and current and current.data(Qt.UserRole) == selected:
                table.selectRow(position)
            else:
                table.selectRow(first)
        table.blockSignals(False)
        self.update_observation_buttons()

    def capture(self, extension, callback):
        if self.worker:
            return False
        for button in self.capture_buttons:
            button.setEnabled(False)
        self.scan_status.show()
        self.callback = callback
        self.worker = SnapshotWorker(extension, self)
        self.worker.finished.connect(self.finish_capture)
        self.worker.start()
        return True

    def finish_capture(self):
        worker, callback = self.worker, self.callback
        self.worker = self.callback = None
        for button in self.capture_buttons:
            button.setEnabled(True)
        self.scan_status.hide()
        callback(worker.snapshot, worker.error)
        if worker.snapshot is not None:
            self.snapshot_ready.emit(worker.snapshot)
        worker.deleteLater()
        self.capture_finished.emit()

    def poll(self):
        if self.worker:
            return
        self.flush_history()
        self.capture("", self.accept_live)

    def accept_live(self, snapshot, error):
        if error:
            self.operation_status.setText(f"Odczyt rejestracji nie powiódł się. {error}")
            return
        if not snapshot.get("Entries") or snapshot.get("Extension"):
            self.operation_status.setText("Pominięto pusty lub niepełny odczyt monitora.")
            return
        label = "Monitorowanie"
        if self.live is None:
            try:
                self.saved_live = self.live = read_monitor_state()
            except (OSError, ValueError) as exc:
                self.operation_status.setText(f"Nie udało się odczytać poprzedniego stanu. {exc}")
            if self.live is not None:
                label = "Od zapisu z " + self.timestamp(self.live.get("Generated", ""))
                self.baselines.setdefault("", (self.live, label))
        self.baselines.setdefault("", (snapshot, "Pierwszy odczyt"))
        if self.live is not None:
            self.record(self.live, snapshot, label)
        self.update_monitor_state(snapshot)
        if self.operation_status.text().startswith("Czekam"):
            self.operation_status.setText("Monitorowanie rejestracji jest aktywne.")

    def update_monitor_state(self, snapshot):
        self.live = snapshot
        if self.pending_history or not snapshot.get("Entries") or snapshot.get("Extension"):
            return
        # The capture time changes on every poll, even when the menu is identical.
        if self.saved_live and dict(self.saved_live, Generated=None) == dict(snapshot, Generated=None):
            return
        try:
            save_monitor_state(snapshot)
            self.saved_live = snapshot
        except OSError as exc:
            self.operation_status.setText(f"Nie zapisano stanu monitora. Ponowię próbę. {exc}")

    def record(self, before, after, label):
        rows = [row for row in compare_snapshots(before, after) if row["Change"] != "MSIX – do weryfikacji"]
        if rows:
            batch = {"Id": str(uuid.uuid4()), "At": datetime.now().astimezone().isoformat(),
                     "Extension": after.get("Extension", ""), "Changes": rows, "Label": label}
            self.history.insert(0, batch)
            self.pending_history.append(batch)
            self.flush_history()
            self.refresh_history()
            self.registry_changed.emit()
        return len(rows)

    def flush_history(self):
        while self.pending_history:
            try:
                append_history(self.pending_history[0])
            except OSError as exc:
                self.operation_status.setText(f"Zmiana jest w oknie. Ponowię zapis dziennika. {exc}")
                return
            self.pending_history.pop(0)

    def run_edit(self, label, extension, action, on_done=None):
        if self.worker:
            QMessageBox.information(self, "Odczyt menu", "Poczekaj na zakończenie trwającego odczytu.")
            return
        self.setCurrentIndex(2)
        self.operation_status.setText(f"{label} · odczyt przed operacją…")

        def before_done(before, error):
            if error:
                self.operation_status.setText(f"Operacja wstrzymana. Nie udało się odczytać stanu przed zmianą. {error}")
                return
            if not extension:
                self.accept_live(before, None)
            try:
                ok, message = action()
            except (OSError, ValueError) as exc:
                ok, message = False, str(exc)
            self.operation_status.setText(f"{message}   |   Odczyt po operacji…")

            def after_done(after, after_error):
                if after_error:
                    self.operation_status.setText(f"{message}   |   Nie udało się odczytać stanu po operacji. {after_error}")
                else:
                    count = self.record(before, after, label)
                    if not extension:
                        self.update_monitor_state(after)
                    self.operation_status.setText(f"{message}   |   Wykryte różnice: {count}")
                    if count:
                        self.setCurrentIndex(2)
                        self.history_picker.setCurrentIndex(0)
                if on_done:
                    on_done(ok, message)

            self.capture(extension, after_done)

        self.capture(extension, before_done)

    def refresh_history(self):
        self.latest_button.setEnabled(bool(self.history))
        self.manual_result = None
        self.history_picker.blockSignals(True)
        self.history_picker.clear()
        self.history_picker.addItems([
            f"{self.timestamp(row['At'])}   |   {row.get('Label') or 'Porównywarka'}"
            f"   |   {row.get('Extension') or 'wpisy ogólne'}   |   {len(row['Changes'])}"
            for row in self.history
        ])
        self.history_picker.setCurrentIndex(0)
        self.history_picker.blockSignals(False)
        self.select_batch(0)

    def select_batch(self, index):
        if 0 <= index < len(self.history):
            batch = self.history[index]
            if self.operation_status.text().startswith("Wynik ręcznego"):
                self.operation_status.setText("Wyświetlam zapis z historii.")
            self.show_changes(batch["Changes"], self.history_picker.itemText(index), batch.get("Extension") or "")

        elif index == len(self.history) and self.manual_result:
            self.operation_status.setText("Wynik ręcznego porównania.")
            self.show_changes(*self.manual_result)

    def show_comparison(self, rows, title, extension):
        if not rows and self.history:
            # Keep the selected history visible when there are no new differences.
            if self.history_picker.currentIndex() >= len(self.history):
                self.history_picker.setCurrentIndex(0)
            self.operation_status.setText(f"{title} · Brak różnic. Tabela pokazuje wybrany zapis z historii.")
            return
        self.manual_result = (rows, title, extension)
        index = len(self.history)
        self.history_picker.blockSignals(True)
        if self.history_picker.count() > index:
            self.history_picker.removeItem(index)
        self.history_picker.addItem(f"Porównanie ręczne · {title} · {len(rows)}")
        self.history_picker.setCurrentIndex(index)
        self.history_picker.blockSignals(False)
        self.select_batch(index)

    def show_changes(self, rows, title, extension=""):
        self.displayed_changes = rows
        self.displayed_extension = extension
        self.changes_table.setCurrentCell(-1, -1)
        self.show_entry(-1)
        self.change_status.setText(f"{title}   |   Różnice: {len(rows)}")
        table_rows = []
        for row in rows:
            item = row["New"] or row["Old"]
            table_rows.append((row["Change"], item.get("DisplayName") or item.get("Name"), item.get("Source")))
        self.fill(self.changes_table, table_rows)
        if rows:
            self.changes_table.selectRow(0)

    def show_entry(self, row, *_):
        self.change_registry_button.setEnabled(0 <= row < len(self.displayed_changes))
        self.change_menu_button.setEnabled(0 <= row < len(self.displayed_changes))
        if not 0 <= row < len(self.displayed_changes):
            self.details.clear()
            return
        change = self.displayed_changes[row]
        parts = []
        for field, heading in (("Old", "Przed"), ("New", "Po")):
            item = change[field]
            if item:
                parts.append("\n".join((heading, item.get("Name", ""), item.get("State", ""),
                                          item.get("Source", ""), item.get("Target", ""), item.get("Details", ""))))
        self.details.setPlainText("\n\n".join(parts))

    def ask_snapshot(self, title):
        directory = SNAPSHOTS if SNAPSHOTS.is_dir() else DATA
        path, _ = QFileDialog.getOpenFileName(self, title, str(directory), "Zapis stanu (*.json)")
        return Path(path) if path else None

    def save_snapshot(self):
        directory = SNAPSHOTS if SNAPSHOTS.is_dir() else DATA
        proposed = directory / datetime.now().strftime("Menu-%Y-%m-%d_%H%M%S.json")
        path, _ = QFileDialog.getSaveFileName(self, "Zapisz stan", str(proposed), "Zapis stanu (*.json)")
        if not path:
            return
        try:
            extension = extension_for(self.scope.text())
        except ValueError as exc:
            self.operation_status.setText(str(exc))
            return

        def save(snapshot, error):
            if error:
                self.operation_status.setText(error)
                return
            try:
                Path(path).write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
                self.baselines.setdefault(extension, (snapshot, Path(path).name))
                self.operation_status.setText(f"Zapisano {Path(path).name}.")
            except OSError as exc:
                self.operation_status.setText(str(exc))

        if not self.capture(extension, save):
            self.operation_status.setText("Nie zapisano pliku. Po odczycie wybierz ponownie „Zapisz stan”.")

    def choose_baseline(self):
        path = self.ask_snapshot("Wybierz wcześniejszy zapis bazowy")
        if path:
            try:
                snapshot = read_snapshot(path)
                extension = snapshot.get("Extension") or ""
                self.baselines[extension] = (snapshot, path.name)
                self.scope.setText(extension)
                self.operation_status.setText(f"Baza porównania · {path.name}")
            except (OSError, ValueError) as exc:
                self.operation_status.setText(str(exc))

    def compare_now(self):
        try:
            extension = extension_for(self.scope.text())
        except ValueError as exc:
            self.operation_status.setText(str(exc))
            return

        def compare(snapshot, error):
            if error:
                self.operation_status.setText(error)
                return
            if extension not in self.baselines:
                self.baselines[extension] = (snapshot, "Pierwszy odczyt")
                self.operation_status.setText("Ustawiono bazę. Ponowne porównanie pokaże późniejsze zmiany.")
                return
            before, label = self.baselines[extension]
            self.show_comparison(compare_snapshots(before, snapshot), f"{label} → aktualny odczyt", extension)

        self.capture(extension, compare)

    def compare_files(self):
        before = self.ask_snapshot("Wybierz wcześniejszy zapis")
        if not before:
            return
        after = self.ask_snapshot("Wybierz nowszy zapis")
        if after:
            try:
                before_snapshot, after_snapshot = read_snapshot(before), read_snapshot(after)
                rows = compare_snapshots(before_snapshot, after_snapshot)
                self.show_comparison(rows, f"{before.name} → {after.name}", after_snapshot.get("Extension") or "")
            except (OSError, ValueError) as exc:
                self.operation_status.setText(str(exc))
