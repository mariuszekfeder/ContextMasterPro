import os
import winreg
from PySide6.QtWidgets import QFileDialog

class ContextHelpers:
    """Biblioteka statycznych narzędzi pomocniczych i Skanera AppPaths."""
    
    TRICKS = {
        "Otwórz w Notatniku (Edycja kodu)": r'notepad.exe "%1"',
        "Uruchom Wiersz Poleceń (CMD) tutaj": r'cmd.exe /s /k pushd "%V"',
        "Kopiuj ścieżkę jako tekst": r'cmd.exe /c echo "%1" | clip',
        "Przejmij na własność (TakeOwnership)": r'cmd.exe /c takeown /f "%1" && icacls "%1" /grant administrators:F',
        "🛡️ Zablokuj EXE w Zaporze (Outbound)": r'powershell.exe -WindowStyle Hidden -Command "Start-Process PowerShell -ArgumentList \'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command New-NetFirewallRule -DisplayName \\\"Blokada_ContextMaster\\\" -Direction Outbound -Program \\\"%1\\\" -Action Block\' -Verb RunAs"',
        "🔓 Dodaj do wykluczeń Defendera (Plik)": r'powershell.exe -WindowStyle Hidden -Command "Start-Process PowerShell -ArgumentList \'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command Add-MpPreference -ExclusionPath \\\"%1\\\"\' -Verb RunAs"',
        "🔓 Dodaj do wykluczeń Defendera (Folder)": r'powershell.exe -WindowStyle Hidden -Command "Start-Process PowerShell -ArgumentList \'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command Add-MpPreference -ExclusionPath \\\"%V\\\"\' -Verb RunAs"',
        "🗑️ Siłowe usunięcie folderu (Bypass limitu znaków)": r'cmd.exe /c "mkdir %temp%\pusty_katalog & robocopy %temp%\pusty_katalog \"%V\" /mir & rmdir %temp%\pusty_katalog & rmdir \"%V\""'
    }

    @staticmethod
    def format_for_reg(path: str) -> str:
        return path.replace("\\", "\\\\")

    @staticmethod
    def open_sendto_folder():
        try:
            sendto_path = os.path.join(os.environ["APPDATA"], "Microsoft", "Windows", "SendTo")
            os.startfile(sendto_path)
        except Exception: pass

    @staticmethod
    def scan_registry_for_apps() -> dict:
        # [SYS] Klasyczny skaner synchroniczny (zachowany dla kompatybilności wstecznej)
        apps = {}
        try:
            path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    app_key_name = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, app_key_name) as app_key:
                        try:
                            exe_path, _ = winreg.QueryValueEx(app_key, "")
                            if exe_path and os.path.exists(exe_path):
                                name = app_key_name.lower().replace(".exe", "").capitalize()
                                apps[name] = {"exe": exe_path, "icon": f"{exe_path},0"}
                        except Exception: continue
        except Exception: pass
        return apps

    @staticmethod
    def get_exe_path() -> str:
        path, _ = QFileDialog.getOpenFileName(None, "Wybierz plik wykonywalny", "C:\\", "Aplikacje i Skrypty (*.exe *.bat *.cmd *.py);;Wszystkie pliki (*.*)")
        return path

    @staticmethod
    def get_folder_path() -> str:
        path = QFileDialog.getExistingDirectory(None, "Wybierz folder", "C:\\")
        return path