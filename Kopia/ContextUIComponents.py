from PySide6.QtWidgets import (QDialog, QVBoxLayout, QLineEdit, QListWidget, 
                               QHBoxLayout, QPushButton, QWidget, QTextEdit)
from PySide6.QtCore import Qt, QThread, Signal
from datetime import datetime
import os
import winreg

# --- ARKUSZ STYLÓW (Globalny) ---
SONICLAB_STYLESHEET = """
QMainWindow, QWidget#AppSurface, QWidget#Content { background: #f2f5fa; }
QWidget { color: #17283e; font-family: 'Segoe UI'; font-size: 10pt; }
QFrame#Navigation { background: #142638; border: 0; }
QLabel#BrandTitle { color: #f1f6fc; font-size: 16pt; font-weight: 700; padding: 3px 4px 11px; }
QListWidget#Sidebar { background: #142638; border: 0; outline: 0; padding: 0; }
QListWidget#Sidebar::item { color: #c6d6e8; padding: 11px 11px; margin: 2px 0; border-radius: 6px; }
QListWidget#Sidebar::item:hover { background: #223b52; }
QListWidget#Sidebar::item:selected { background: #285980; color: #ffffff; font-weight: 600; }
QPushButton#NavigationButton { background: #21394f; border-color: #3a566e; color: #eef5fc; }
QPushButton#NavigationButton:hover { background: #315370; }
QLabel#PageTitle { font-size: 24pt; font-weight: 700; color: #142638; }
QLabel#PageDescription { color: #52657a; padding-bottom: 6px; }
QLabel#SectionTitle { font-size: 12pt; font-weight: 600; color: #17283e; }
QLabel#StatusCard { background: #e8f1fb; color: #214766; border: 1px solid #d5e5f4; border-radius: 6px; padding: 10px; }
QFrame#Panel { background: #ffffff; border: 1px solid #d9e3ee; border-radius: 8px; }
QListWidget, QTableWidget, QTreeView, QScrollArea {
    background: #ffffff; alternate-background-color: #f5f8fc; border: 1px solid #d9e3ee;
    border-radius: 6px; outline: none; gridline-color: #e6edf5;
}
QListWidget::item { padding: 4px 7px; }
QListWidget::item:selected, QTableWidget::item:selected, QTreeView::item:selected { background: #d7e9fc; color: #15395e; }
QTableWidget::item { padding: 4px 6px; }
QHeaderView::section { background: #eaf0f8; padding: 8px 7px; border: none; border-bottom: 1px solid #cfdeed; font-weight: 600; color: #344b63; text-align: left; }
QPushButton {
    background: #ffffff; color: #18344e; border: 1px solid #c8d7e5; border-radius: 6px;
    padding: 7px 11px; font-weight: 600; min-height: 16px;
}
QPushButton:hover { background: #eaf3fd; border-color: #7aa4cf; }
QPushButton:disabled { background: #f0f3f7; border-color: #dbe3eb; color: #78889a; }
QPushButton#Primary { background: #2364a5; color: #ffffff; border: 1px solid #2364a5; }
QPushButton#Primary:hover { background: #1d548c; }
QPushButton#Primary:disabled { background: #8caac8; border-color: #8caac8; color: #ffffff; }
QLineEdit, QComboBox, QTextEdit { background: #ffffff; border: 1px solid #c8d7e5; border-radius: 6px; padding: 7px; color: #17283e; }
QComboBox QAbstractItemView { background: #ffffff; color: #17283e; selection-background-color: #d7e9fc; selection-color: #15395e; }
QLineEdit:focus, QComboBox:focus, QTextEdit:focus { border-color: #2364a5; }
QTextEdit#RegDisplay, QTextEdit#Terminal { font-family: Consolas; font-size: 9pt; }
QTextEdit#Terminal { background: #f7faff; color: #315474; }
QLabel#MenuPreview { background: #ffffff; }
QLabel#EmptyMenuCanvas { background: #ffffff; color: #536981; border: 1px solid #d9e3ee; border-radius: 6px; }
QFrame#MenuSeparator { color: #c1cfdf; background: #f0f4f9; }
QSplitter::handle { background: #e4ecf5; }
QScrollArea > QWidget > QWidget { background: #ffffff; }
QStatusBar { background: #f2f5fa; color: #52657a; border-top: 1px solid #d9e3ee; }
QDialog, QMessageBox { background: #f2f5fa; }
"""

# --- [THREAD] ASYNCHRONICZNY GLOBALNY SKANER INSTALACJI (HKLM + HKCU) ---
class AppPathsScannerThread(QThread):
    scan_finished = Signal(dict)

    def run(self):
        apps = {}
        # Lista lokalizacji instalacyjnych w rejestrze Windows (64-bit, 32-bit oraz User Scope)
        targets = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_64KEY),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_32KEY),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", 0)
        ]

        for root, base_path, flags in targets:
            try:
                with winreg.OpenKey(root, base_path, 0, winreg.KEY_READ | flags) as key:
                    num_subkeys = winreg.QueryInfoKey(key)[0]
                    for i in range(num_subkeys):
                        try:
                            subkey_name = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, subkey_name, 0, winreg.KEY_READ | flags) as subkey:
                                # Obsługa kluczy deinstalatora
                                if "Uninstall" in base_path:
                                    try: display_name, _ = winreg.QueryValueEx(subkey, "DisplayName")
                                    except Exception: continue
                                    
                                    exe_path = ""
                                    # Krok 1: Próba wyciągnięcia ścieżki z pliku wykonywalnego instalacji/lokalizacji
                                    try:
                                        app_path, _ = winreg.QueryValueEx(subkey, "InstallLocation")
                                        if app_path and os.path.exists(app_path):
                                            for root_dir, _, files in os.walk(app_path):
                                                for file in files:
                                                    if file.endswith(".exe") and not "uninstall" in file.lower():
                                                        exe_path = os.path.join(root_dir, file)
                                                        break
                                                if exe_path: break
                                    except Exception: pass

                                    # Krok 2: Odpytanie o ikonę wyświetlaną w panelu sterowania, jeśli brak ścieżki bezpośredniej
                                    if not exe_path:
                                        try:
                                            display_icon, _ = winreg.QueryValueEx(subkey, "DisplayIcon")
                                            clean_icon = display_icon.split(",")[0].strip('"')
                                            if clean_icon.endswith(".exe") and os.path.exists(clean_icon):
                                                exe_path = clean_icon
                                        except Exception: pass

                                    if display_name and exe_path and os.path.exists(exe_path):
                                        name = str(display_name).strip()
                                        if name not in apps:
                                            apps[name] = {"exe": exe_path, "icon": f"{exe_path},0"}

                                # Obsługa kluczy App Paths (Fallback)
                                else:
                                    try:
                                        exe_path, _ = winreg.QueryValueEx(subkey, "")
                                        if exe_path and os.path.exists(exe_path):
                                            name = subkey_name.lower().replace(".exe", "").capitalize()
                                            if name not in apps:
                                                apps[name] = {"exe": exe_path, "icon": f"{exe_path},0"}
                                    except Exception: pass
                        except Exception: continue
            except Exception: pass

        # Sortowanie alfabetyczne znalezionych programów przed przekazaniem do UI
        sorted_apps = dict(sorted(apps.items()))
        self.scan_finished.emit(sorted_apps)

# --- MECHANIKA B: KONSOLA Z LOGOWANIEM DO PLIKU ---
class EventConsole(QWidget):
    def __init__(self, log_file):
        super().__init__()
        self.log_file = log_file
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(0, 0, 0, 0)
        self.layout.setSpacing(0)
        
        self.header_btn = QPushButton("Komunikaty programu")
        self.header_btn.setCursor(Qt.PointingHandCursor)
        self.header_btn.setFixedHeight(24)
        self.header_btn.clicked.connect(self.toggle_console)
        self.layout.addWidget(self.header_btn)

        self.display = QTextEdit()
        self.display.setObjectName("Terminal")
        self.display.setReadOnly(True)
        self.display.setFixedHeight(75) 
        self.layout.addWidget(self.display)
        
        self.is_visible = False
        self.display.hide()

    def toggle_console(self):
        self.is_visible = not self.is_visible
        self.display.setVisible(self.is_visible)

    def log(self, tag: str, message: str):
        t = datetime.now().strftime("%H:%M:%S")
        log_entry = f"[{t}] [{tag}] {message}"
        self.display.append(log_entry)
        self.display.verticalScrollBar().setValue(self.display.verticalScrollBar().maximum())
        
        try:
            with open(self.log_file, "a", encoding="utf-16") as f:
                f.write(log_entry + "\n")
        except Exception: pass

# --- OKNO MODALNE SKANERA ---
class AppScannerDialog(QDialog):
    def __init__(self, apps_dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Zainstalowane Aplikacje (Skaner)")
        self.setMinimumSize(500, 600)
        self.setStyleSheet("""
            QDialog { background-color: #ffffff; }
            QLabel { color: #000000; font-weight: bold; }
            QListWidget { background-color: #ffffff; color: #000000; border: 1px solid #babbbe; border-radius: 8px; outline: none; }
            QListWidget::item { padding: 8px; border-bottom: 1px solid #f0f2f5; }
            QListWidget::item:selected { background-color: #e8f0fe; color: #1a73e8; font-weight: bold; }
        """)

        self.apps_dict = apps_dict
        self.selected_app = None
        
        layout = QVBoxLayout(self)
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Wyszukaj aplikację...")
        self.search_box.textChanged.connect(self.filter_apps)
        layout.addWidget(self.search_box)
        
        self.list_widget = QListWidget()
        layout.addWidget(self.list_widget)
        self.populate_list(apps_dict.keys())
        self.list_widget.itemDoubleClicked.connect(self.accept_selection)
        
        btn_layout = QHBoxLayout()
        btn_cancel = QPushButton("Anuluj")
        btn_cancel.clicked.connect(self.reject)
        
        self.btn_ok = QPushButton("Wybierz")
        self.btn_ok.setObjectName("Primary")
        self.btn_ok.clicked.connect(self.accept_selection)
        
        btn_layout.addStretch()
        btn_layout.addWidget(btn_cancel)
        btn_layout.addWidget(self.btn_ok)
        layout.addLayout(btn_layout)

    def populate_list(self, names):
        self.list_widget.clear()
        for name in names: self.list_widget.addItem(name)

    def filter_apps(self, text):
        filtered = [name for name in self.apps_dict.keys() if text.lower() in name.lower()]
        self.populate_list(filtered)

    def accept_selection(self):
        item = self.list_widget.currentItem()
        if item:
            self.selected_app = item.text()
            self.accept()
