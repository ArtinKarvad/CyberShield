import sys
import json
import urllib.error
import urllib.request

from PyQt6.QtCore import QEasingCurve, QPropertyAnimation, Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QComboBox, QFileDialog, QFrame,
    QGraphicsOpacityEffect, QGroupBox, QHeaderView, QHBoxLayout, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QProgressBar, QPushButton, QTabWidget, QTableWidget,
    QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
)


TEXT = {
    "en": {
        "theme": "Theme", "dark": "Dark", "light": "Light",
        "last_scan": "LAST SCAN", "scan_waiting": "Waiting for a scan",
        "scan_findings": "Suspicious files listed below", "scan_done": "Scan complete",
        "connected": "Backend connected", "disconnected": "Waiting for backend connection",
        "step_select": "1  Choose target", "step_scan": "2  Scan files", "step_results": "3  Review results",
        "scan_running": "Scanning...", "scan_clean": "Scan complete - no findings",
        "no_findings": "No suspicious files found.",
        "theme": "Theme", "dark": "Dark", "light": "Light",
        "last_scan": "LAST SCAN", "scan_waiting": "Waiting for a scan",
        "connected": "Backend connected", "disconnected": "Waiting for backend connection",
        "step_select": "1  Choose target", "step_scan": "2  Scan files", "step_results": "3  Review results",
        "scan_running": "Scanning…", "scan_clean": "Scan complete · no findings",
        "event_time_unknown": "—", "no_findings": "No suspicious files found.",
        "window": "CyberShield | Security Console", "language": "English",
        "tabs": ["Overview", "Network monitor", "File scanner", "Settings"],
        "offline": "Offline", "monitoring": "Monitoring", "ready": "SYSTEM READY",
        "dashboard": "Security overview", "dashboard_detail": "A live snapshot of network activity and detected threats.",
        "metrics": ["EVENTS TODAY", "FLAGGED SOURCES", "CONNECTIONS"],
        "metric_notes": ["No events recorded", "No suspicious sources", "Waiting for monitor"],
        "alerts": "Recent alerts", "columns_alert": ["Time", "Event", "Source", "Severity", "Details"],
        "empty_alert": "No alerts yet", "empty_alert_detail": "Start network monitoring to see activity here.",
        "network": "Network monitor", "network_detail": "Control packet monitoring and review the latest activity.",
        "controls": "Monitor controls", "start": "Start monitoring", "stop": "Stop",
        "stopped": "Monitoring is stopped", "active": "Network monitoring is active",
        "log": "Activity log", "log_placeholder": "Network events will appear here when monitoring starts.",
        "scanner": "File scanner", "scanner_detail": "Choose a folder to inspect or run a quick scan of common locations.",
        "target": "Scan target", "path": "Select or enter a file or folder path…", "browse": "Browse",
        "scan": "Scan selected path", "quick": "Quick scan", "results": "Scan results",
        "columns_scan": ["File", "Risk level", "Findings", "SHA-256"], "settings": "Settings",
        "settings_detail": "Application information and current configuration.", "about": "About this console",
        "about_detail": "Network threat monitoring and file scanning desktop interface.",
        "backend": "Backend API: http://localhost:5000",
        "backend_note": "Monitoring and scan actions are available when the local backend is running.",
        "pick_path": "Choose a scan target", "pick_path_detail": "Enter a file or folder path, or use Browse first.",
        "scan_unavailable": "Scanner backend required",
        "scan_unavailable_detail": "The scan interface is ready, but scan execution is not connected yet. Start the CyberShield backend and connect its scan endpoint to enable real scans.",
        "scan_unavailable_status": "SCAN BACKEND REQUIRED",
        "scan_done": "Scan complete · 0 findings", "monitor_started": "[SYSTEM] Monitoring started.",
        "monitor_stopped": "[SYSTEM] Monitoring stopped.", "footer_brand": "CYBERSHIELD  •  DESKTOP",
    },
    "fa": {
        "theme": "\u067e\u0648\u0633\u062a\u0647", "dark": "\u062a\u0627\u0631\u06cc\u06a9", "light": "\u0631\u0648\u0634\u0646",
        "last_scan": "\u0622\u062e\u0631\u06cc\u0646 \u0627\u0633\u06a9\u0646", "scan_waiting": "\u062f\u0631 \u0627\u0646\u062a\u0638\u0627\u0631 \u0627\u0633\u06a9\u0646",
        "scan_findings": "\u0641\u0627\u06cc\u0644\u0647\u0627\u06cc \u0645\u0634\u06a9\u0648\u06a9 \u062f\u0631 \u0641\u0647\u0631\u0633\u062a \u0632\u06cc\u0631 \u0647\u0633\u062a\u0646\u062f", "scan_done": "\u0627\u0633\u06a9\u0646 \u06a9\u0627\u0645\u0644 \u0634\u062f",
        "connected": "\u0627\u062a\u0635\u0627\u0644 \u0628\u0647 \u0628\u06a9-\u0627\u0646\u062f \u0628\u0631\u0642\u0631\u0627\u0631 \u0627\u0633\u062a", "disconnected": "\u062f\u0631 \u0627\u0646\u062a\u0638\u0627\u0631 \u0627\u062a\u0635\u0627\u0644 \u0628\u0647 \u0628\u06a9-\u0627\u0646\u062f",
        "step_select": "\u06f1  \u0627\u0646\u062a\u062e\u0627\u0628 \u0645\u0633\u06cc\u0631", "step_scan": "\u06f2  \u0627\u0633\u06a9\u0646 \u0641\u0627\u06cc\u0644-\u0647\u0627", "step_results": "\u06f3  \u0628\u0631\u0631\u0633\u06cc \u0646\u062a\u0627\u06cc\u062c",
        "scan_running": "\u062f\u0631 \u062d\u0627\u0644 \u0627\u0633\u06a9\u0646...", "scan_clean": "\u0627\u0633\u06a9\u0646 \u067e\u0627\u06cc\u0627\u0646 \u06cc\u0627\u0641\u062a - \u0645\u0648\u0631\u062f \u0645\u0634\u06a9\u0648\u06a9\u06cc \u067e\u06cc\u062f\u0627 \u0646\u0634\u062f",
        "no_findings": "\u0641\u0627\u06cc\u0644 \u0645\u0634\u06a9\u0648\u06a9\u06cc \u067e\u06cc\u062f\u0627 \u0646\u0634\u062f.",
        "theme": "Ø¾ÙˆØ³ØªÙ‡", "dark": "ØªØ§Ø±ÛŒÚ©", "light": "Ø±ÙˆØ´Ù†",
        "last_scan": "Ø¢Ø®Ø±ÛŒÙ† Ø§Ø³Ú©Ù†", "scan_waiting": "Ø¯Ø± Ø§Ù†ØªØ¸Ø§Ø± Ø§Ø³Ú©Ù†",
        "connected": "Ø§ØªØµØ§Ù„ Ø¨Ù‡ Ø¨Ú©â€ŒØ§Ù†Ø¯ Ø¨Ø±Ù‚Ø±Ø§Ø± Ø§Ø³Øª", "disconnected": "Ø¯Ø± Ø§Ù†ØªØ¸Ø§Ø± Ø§ØªØµØ§Ù„ Ø¨Ù‡ Ø¨Ú©â€ŒØ§Ù†Ø¯",
        "step_select": "Û±  Ø§Ù†ØªØØ§Ø¨ Ù…Ø³ÛŒØ±", "step_scan": "Û²  Ø§Ø³Ú©Ù† ÙØ§ÛŒÙ„â€ŒÙ‡Ø§", "step_results": "Û³  Ø¨Ø±Ø±Ø³ÛŒ Ù†ØªØ§ÛŒØ¬",
        "scan_running": "Ø¯Ø± Ø­Ø§Ù„ Ø§Ø³Ú©Ù†â€¦", "scan_clean": "Ø§Ø³Ú©Ù† Ù¾Ø§ÛŒØ§Ù† ÛŒØ§ÙØª · Ù…ÙˆØ±Ø¯ Ù…Ø´Ú©ÙˆÚ©ÛŒ Ù¾ÛŒØ¯Ø§ Ù†Ø´Ø¯",
        "event_time_unknown": "—", "no_findings": "ÙØ§ÛŒÙ„ Ù…Ø´Ú©ÙˆÚ©ÛŒ Ù¾ÛŒØ¯Ø§ Ù†Ø´Ø¯.",
        "window": "سایبرشیلد | کنسول امنیتی", "language": "فارسی",
        "tabs": ["نمای کلی", "پایش شبکه", "اسکن فایل", "تنظیمات"],
        "offline": "آفلاین", "monitoring": "در حال پایش", "ready": "آماده",
        "dashboard": "نمای کلی امنیت", "dashboard_detail": "نمای زنده‌ای از فعالیت شبکه و تهدیدهای شناسایی‌شده.",
        "metrics": ["رویدادهای امروز", "مبدأهای مشکوک", "اتصال‌ها"],
        "metric_notes": ["هنوز رویدادی ثبت نشده", "مبدأ مشکوکی شناسایی نشده", "در انتظار شروع پایش"],
        "alerts": "هشدارهای اخیر", "columns_alert": ["زمان", "رویداد", "مبدأ", "شدت", "جزئیات"],
        "empty_alert": "هنوز هشداری ثبت نشده", "empty_alert_detail": "برای مشاهدهٔ فعالیت، پایش شبکه را شروع کنید.",
        "network": "پایش شبکه", "network_detail": "پایش شبکه را کنترل کنید و فعالیت‌های اخیر را ببینید.",
        "controls": "کنترل پایش", "start": "شروع پایش", "stop": "توقف",
        "stopped": "پایش متوقف است", "active": "پایش شبکه فعال است",
        "log": "گزارش فعالیت", "log_placeholder": "با شروع پایش، رویدادهای شبکه اینجا نمایش داده می‌شوند.",
        "scanner": "اسکن فایل", "scanner_detail": "یک پوشه را برای بررسی انتخاب کنید یا اسکن سریع را اجرا کنید.",
        "target": "مسیر اسکن", "path": "مسیر فایل یا پوشه را وارد یا انتخاب کنید…", "browse": "انتخاب پوشه",
        "scan": "اسکن مسیر انتخاب‌شده", "quick": "اسکن سریع", "results": "نتایج اسکن",
        "columns_scan": ["فایل", "سطح خطر", "یافته‌ها", "SHA-256"], "settings": "تنظیمات",
        "settings_detail": "اطلاعات برنامه و پیکربندی فعلی.", "about": "دربارهٔ کنسول",
        "about_detail": "رابط دسکتاپ پایش تهدیدهای شبکه و اسکن فایل.",
        "backend": "رابط برنامه‌نویسی بک‌اند: http://localhost:5000",
        "backend_note": "برای اجرای عملیات، بک‌اند محلی باید فعال باشد.",
        "pick_path": "انتخاب مسیر اسکن", "pick_path_detail": "یک مسیر فایل یا پوشه وارد کنید یا ابتدا پوشه‌ای را انتخاب کنید.",
        "scan_unavailable": "نیاز به بک‌اند اسکن",
        "scan_unavailable_detail": "رابط اسکن آماده است، اما اجرای اسکن هنوز متصل نشده است. برای فعال‌شدن اسکن واقعی، بک‌اند CyberShield را اجرا و نقطهٔ پایانی اسکن را متصل کنید.",
        "scan_unavailable_status": "بک‌اند اسکن لازم است",
        "scan_done": "اسکن کامل شد · ۰ مورد", "monitor_started": "[سیستم] پایش شروع شد.",
        "monitor_stopped": "[سیستم] پایش متوقف شد.", "footer_brand": "سایبرشیلد  •  کنسول دسکتاپ",
    },
}


def _repair_text(value):
    """Repair UTF-8 text that was accidentally decoded through Windows-1252."""
    if not isinstance(value, str) or not any(ch in value for ch in "ØÙÛâÃ"):
        return value
    raw = bytearray()
    try:
        for char in value:
            if ord(char) <= 255:
                raw.append(ord(char))
            else:
                raw.extend(char.encode("cp1252"))
        return raw.decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return value


for _language, _entries in TEXT.items():
    for _key, _value in _entries.items():
        if isinstance(_value, list):
            _entries[_key] = [_repair_text(item) for item in _value]
        else:
            _entries[_key] = _repair_text(_value)


TEXT["en"].update({
    "defender_protected": "Microsoft Defender real-time protection is on",
    "defender_off": "Microsoft Defender real-time protection is off",
    "defender_unavailable": "Microsoft Defender is unavailable",
    "defender_signatures": "Security intelligence",
    "update_signatures": "Update signatures",
    "update_running": "Updating security intelligence...",
    "update_done": "Security intelligence updated",
    "full_scan": "Full drive scan",
    "full_scan_confirm": "A full scan of the Windows drive can take a long time. Start it now?",
    "remediate": "Review / quarantine",
    "remediate_confirm": "After your approval, Microsoft Defender will rescan this exact file and apply its configured response. Depending on Windows policy, that can quarantine, clean, or remove it. Continue?",
    "remediate_done": "Microsoft Defender action finished. Check Windows Security for the final action.",
    "action": "Action",
    "scan_done": "Scan complete",
    "scan_findings": "Suspicious files listed below",
    "scan_review": "Defender reported an issue; review Windows Security details",
    "quarantine": "Quarantine (confirm)",
    "quarantine_confirm": "This file will be encrypted for your Windows account, then removed from its current location. You can restore it here later. Continue?",
    "quarantine_done": "File encrypted and moved to CyberShield quarantine.",
    "quarantine_title": "Encrypted quarantine",
    "quarantine_empty": "No quarantined items",
    "restore": "Restore",
    "restore_confirm": "Restore this file to its original location? It may be unsafe to open.",
    "restored": "File restored. Do not open it unless you trust it.",
})
TEXT["fa"].update({
    "defender_protected": "\u062d\u0641\u0627\u0638\u062a \u0648\u0627\u0642\u0639\u06cc Microsoft Defender \u0641\u0639\u0627\u0644 \u0627\u0633\u062a",
    "defender_off": "\u062d\u0641\u0627\u0638\u062a \u0648\u0627\u0642\u0639\u06cc Microsoft Defender \u062e\u0627\u0645\u0648\u0634 \u0627\u0633\u062a",
    "defender_unavailable": "Microsoft Defender \u062f\u0631 \u062f\u0633\u062a\u0631\u0633 \u0646\u06cc\u0633\u062a",
    "defender_signatures": "\u0627\u0637\u0644\u0627\u0639\u0627\u062a \u0627\u0645\u0646\u06cc\u062a\u06cc",
    "update_signatures": "\u0628\u0647\u200c\u0631\u0648\u0632\u0631\u0633\u0627\u0646\u06cc \u0627\u0645\u0636\u0627\u0647\u0627",
    "update_running": "\u062f\u0631 \u062d\u0627\u0644 \u0628\u0647\u200c\u0631\u0648\u0632\u0631\u0633\u0627\u0646\u06cc...",
    "update_done": "\u0627\u0637\u0644\u0627\u0639\u0627\u062a \u0627\u0645\u0646\u06cc\u062a\u06cc \u0628\u0647\u200c\u0631\u0648\u0632 \u0634\u062f",
    "full_scan": "\u0627\u0633\u06a9\u0646 \u06a9\u0627\u0645\u0644 \u062f\u0631\u0627\u06cc\u0648",
    "full_scan_confirm": "\u0627\u0633\u06a9\u0646 \u06a9\u0627\u0645\u0644 \u062f\u0631\u0627\u06cc\u0648 \u0648\u06cc\u0646\u062f\u0648\u0632 \u0645\u0645\u06a9\u0646 \u0627\u0633\u062a \u0632\u0645\u0627\u0646\u200c\u0628\u0631 \u0628\u0627\u0634\u062f. \u0627\u0644\u0627\u0646 \u0634\u0631\u0648\u0639 \u0634\u0648\u062f\u061f",
    "remediate": "\u0628\u0631\u0631\u0633\u06cc / \u0642\u0631\u0646\u0637\u06cc\u0646\u0647",
    "remediate_confirm": "\u067e\u0633 \u0627\u0632 \u062a\u0623\u06cc\u06cc\u062f \u0634\u0645\u0627\u060c Microsoft Defender \u0647\u0645\u06cc\u0646 \u0641\u0627\u06cc\u0644 \u0631\u0627 \u0645\u062c\u062f\u062f \u0627\u0633\u06a9\u0646 \u0648 \u0631\u0641\u062a\u0627\u0631 \u062a\u0646\u0638\u06cc\u0645\u200c\u0634\u062f\u0647 \u062e\u0648\u062f \u0631\u0627 \u0627\u0639\u0645\u0627\u0644 \u0645\u06cc\u200c\u06a9\u0646\u062f. \u0628\u0631 \u0627\u0633\u0627\u0633 \u0633\u06cc\u0627\u0633\u062a \u0648\u06cc\u0646\u062f\u0648\u0632\u060c \u0645\u0645\u06a9\u0646 \u0627\u0633\u062a \u0641\u0627\u06cc\u0644 \u0642\u0631\u0646\u0637\u06cc\u0646\u0647\u060c \u067e\u0627\u06a9\u200c\u0633\u0627\u0632\u06cc \u06cc\u0627 \u062d\u0630\u0641 \u0634\u0648\u062f. \u0627\u062f\u0627\u0645\u0647 \u0645\u06cc\u200c\u062f\u0647\u06cc\u061f",
    "remediate_done": "\u0627\u0642\u062f\u0627\u0645 Microsoft Defender \u067e\u0627\u06cc\u0627\u0646 \u06cc\u0627\u0641\u062a. \u0628\u0631\u0627\u06cc \u062f\u06cc\u062f\u0646 \u0646\u062a\u06cc\u062c\u0647 \u0646\u0647\u0627\u06cc\u06cc \u0628\u0647 Windows Security \u0645\u0631\u0627\u062c\u0639\u0647 \u06a9\u0646\u06cc\u062f.",
    "action": "\u0627\u0642\u062f\u0627\u0645",
    "scan_done": "\u0627\u0633\u06a9\u0646 \u06a9\u0627\u0645\u0644 \u0634\u062f",
    "scan_findings": "\u0641\u0627\u06cc\u0644\u0647\u0627\u06cc \u0645\u0634\u06a9\u0648\u06a9 \u067e\u0627\u06cc\u06cc\u0646 \u0647\u0633\u062a\u0646\u062f",
    "scan_review": "Defender \u0645\u0634\u06a9\u0644\u06cc \u06af\u0632\u0627\u0631\u0634 \u06a9\u0631\u062f? \u062c\u0632\u0626\u06cc\u0627\u062a Windows Security \u0631\u0627 \u0628\u0631\u0631\u0633\u06cc \u06a9\u0646\u06cc\u062f",
    "quarantine": "\u0642\u0631\u0646\u0637\u06cc\u0646\u0647 \u0628\u0627 \u062a\u0623\u06cc\u06cc\u062f",
    "quarantine_confirm": "\u0627\u06cc\u0646 \u0641\u0627\u06cc\u0644 \u0628\u0627 \u062d\u0633\u0627\u0628 \u0648\u06cc\u0646\u062f\u0648\u0632 \u0634\u0645\u0627 \u0631\u0645\u0632\u06af\u0630\u0627\u0631\u06cc \u0648 \u0627\u0632 \u0645\u0633\u06cc\u0631 \u0641\u0639\u0644\u06cc \u0628\u0631\u062f\u0627\u0634\u062a\u0647 \u0645\u06cc\u200c\u0634\u0648\u062f. \u0628\u0639\u062f\u0627\u064b \u0645\u06cc\u200c\u062a\u0648\u0627\u0646\u06cc\u062f \u0627\u0632 \u0647\u0645\u06cc\u0646\u062c\u0627 \u0628\u0627\u0632\u06af\u0631\u062f\u0627\u0646\u06cc\u200c\u0627\u0634 \u06a9\u0646\u06cc\u062f. \u0627\u062f\u0627\u0645\u0647 \u0645\u06cc\u200c\u062f\u0647\u06cc\u062f\u061f",
    "quarantine_done": "\u0641\u0627\u06cc\u0644 \u0631\u0645\u0632\u06af\u0630\u0627\u0631\u06cc \u0648 \u0628\u0647 \u0642\u0631\u0646\u0637\u06cc\u0646\u0647 \u0633\u0627\u06cc\u0628\u0631\u0634\u06cc\u0644\u062f \u0645\u0646\u062a\u0642\u0644 \u0634\u062f.",
    "quarantine_title": "\u0642\u0631\u0646\u0637\u06cc\u0646\u0647 \u0631\u0645\u0632\u06af\u0630\u0627\u0631\u06cc\u200c\u0634\u062f\u0647",
    "quarantine_empty": "\u0641\u0627\u06cc\u0644\u06cc \u062f\u0631 \u0642\u0631\u0646\u0637\u06cc\u0646\u0647 \u0646\u06cc\u0633\u062a",
    "restore": "\u0628\u0627\u0632\u06af\u0631\u062f\u0627\u0646\u06cc",
    "restore_confirm": "\u0627\u06cc\u0646 \u0641\u0627\u06cc\u0644 \u0631\u0627 \u0628\u0647 \u0645\u0633\u06cc\u0631 \u0627\u0635\u0644\u06cc \u0628\u0631\u06af\u0631\u062f\u0627\u0646\u06cc\u061f \u0628\u0627\u0632\u06a9\u0631\u062f\u0646 \u0622\u0646 \u0645\u0645\u06a9\u0646 \u0627\u0633\u062a \u062e\u0637\u0631\u0646\u0627\u06a9 \u0628\u0627\u0634\u062f.",
    "restored": "\u0641\u0627\u06cc\u0644 \u0628\u0627\u0632\u06af\u0631\u062f\u0627\u0646\u062f\u0647 \u0634\u062f. \u0627\u06af\u0631 \u0628\u0647 \u0622\u0646 \u0627\u0639\u062a\u0645\u0627\u062f \u0646\u062f\u0627\u0631\u06cc\u062f\u060c \u0628\u0627\u0632\u0634 \u0646\u06a9\u0646\u06cc\u062f.",
})
TEXT["en"]["scanner_detail"] = "Scan files with Microsoft Defender. Findings stay untouched until you approve quarantine."
TEXT["fa"]["scanner_detail"] = "اسکن فایل‌ها با Microsoft Defender انجام می‌شود؛ تا تأیید شما، فایل‌های شناسایی‌شده دست‌نخورده می‌مانند."
TEXT["en"]["backend_note"] = "CyberShield uses Microsoft Defender as its scan engine. Always-on protection is provided by Windows Security; the local backend must be running."
TEXT["fa"]["backend_note"] = "CyberShield برای اسکن از Microsoft Defender استفاده می‌کند. حفاظت همیشگی را Windows Security فراهم می‌کند و بک‌اند محلی باید اجرا باشد."
TEXT["en"]["quick"] = "Common folders"
TEXT["fa"]["quick"] = "پوشه‌های رایج"
TEXT["en"]["full_scan"] = "Windows drive scan"
TEXT["fa"]["full_scan"] = "اسکن درایو ویندوز"
TEXT["en"]["scanner_detail"] = "Custom scans use Microsoft Defender. Common folders checks user temp, startup, and downloads; the full scan checks the Windows drive. Findings stay untouched until you approve quarantine."
TEXT["fa"]["scanner_detail"] = "اسکن سفارشی با Microsoft Defender انجام می‌شود. «پوشه‌های رایج» پوشه‌های موقت، شروع خودکار و دانلودها را می‌گردد؛ اسکن کامل، درایو ویندوز را بررسی می‌کند. فایل‌های شناسایی‌شده تا تأیید شما دست‌نخورده می‌مانند."
TEXT["en"]["columns_scan"].append(TEXT["en"]["action"])
TEXT["fa"]["columns_scan"].append(TEXT["fa"]["action"])


class ApiWorker(QThread):
    completed = pyqtSignal(str, object, str)

    def __init__(self, key, url, method="GET", payload=None, parent=None):
        super().__init__(parent)
        self.key, self.url, self.method, self.payload = key, url, method, payload

    def run(self):
        try:
            data = json.dumps(self.payload).encode("utf-8") if self.payload is not None else None
            request = urllib.request.Request(self.url, data=data, method=self.method)
            if data is not None:
                request.add_header("Content-Type", "application/json")
            timeout = 21600 if self.key in ("scan", "quick_scan", "full_scan", "remediate") else (300 if self.key == "update" else 8)
            with urllib.request.urlopen(request, timeout=timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
            self.completed.emit(self.key, result, "")
        except Exception as error:
            self.completed.emit(self.key, None, str(error))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.language = "en"
        self.monitoring = False
        self.theme = "dark"
        self.api_base = "http://127.0.0.1:5000"
        self._workers = {}
        self._scan_active = False
        self._last_scan_label = None
        self._last_scan_has_findings = False
        self._footer_state = "ready"
        self._cached_events = []
        self.resize(1180, 780)
        self.setMinimumSize(900, 620)
        self._build_ui()
        self._apply_theme()
        self._translate_ui()

    def _build_ui(self):
        root_widget = QWidget()
        root_widget.setObjectName("appRoot")
        self.setCentralWidget(root_widget)
        root = QVBoxLayout(root_widget)
        root.setContentsMargins(28, 22, 28, 18)
        root.setSpacing(18)

        header = QHBoxLayout()
        brand = QVBoxLayout()
        title = QLabel("CYBERSHIELD")
        title.setObjectName("brandTitle")
        self.subtitle = QLabel("SECURITY OPERATIONS CENTER  /  LOCAL CONSOLE")
        self.subtitle.setObjectName("eyebrow")
        brand.addWidget(title)
        brand.addWidget(self.subtitle)
        header.addLayout(brand)
        header.addStretch()
        self.language_picker = QComboBox()
        self.language_picker.addItem("English", "en")
        self.language_picker.addItem("فارسی", "fa")
        self.language_picker.setObjectName("languagePicker")
        self.language_picker.currentIndexChanged.connect(self._change_language)
        header.addWidget(self.language_picker)
        self.status_dot = QLabel("●")
        self.status_dot.setObjectName("statusDot")
        self.status_lbl = QLabel()
        self.status_lbl.setObjectName("statusText")
        status = QHBoxLayout()
        status.setSpacing(9)
        status.addWidget(self.status_dot)
        status.addWidget(self.status_lbl)
        header.addLayout(status)
        root.addLayout(header)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._dashboard_page(), "")
        self.tabs.addTab(self._network_page(), "")
        self.tabs.addTab(self._scanner_page(), "")
        self.tabs.addTab(self._settings_page(), "")
        self.tabs.currentChanged.connect(self._animate_tab)
        root.addWidget(self.tabs, 1)

        footer = QHBoxLayout()
        self.footer_status = QLabel()
        self.footer_status.setObjectName("footerText")
        footer.addWidget(self.footer_status)
        footer.addStretch()
        self.footer_brand = QLabel()
        footer.addWidget(self.footer_brand)
        root.addLayout(footer)

        self.theme_picker = QComboBox()
        self.theme_picker.setObjectName("themePicker")
        self.theme_picker.addItem("Dark", "dark")
        self.theme_picker.addItem("Light", "light")
        self.theme_picker.currentIndexChanged.connect(self._change_theme)
        header.addWidget(self.theme_picker)
        self.backend_status = QLabel()
        self.backend_status.setObjectName("backendStatus")
        footer.insertWidget(0, self.backend_status)

        self._animations = []
        self._connection_animation = None
        self._connection_effect = QGraphicsOpacityEffect(self.status_dot)
        self.status_dot.setGraphicsEffect(self._connection_effect)
        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(3000)
        self._poll_timer.timeout.connect(self._poll_stats)
        self._poll_timer.start()
        self._protection_timer = QTimer(self)
        self._protection_timer.setInterval(30000)
        self._protection_timer.timeout.connect(self._poll_protection)
        self._protection_timer.start()
        self._poll_stats()
        self._poll_protection()

    def _heading(self, title, detail):
        box = QVBoxLayout()
        box.setSpacing(5)
        title_label = QLabel(title)
        title_label.setObjectName("pageTitle")
        detail_label = QLabel(detail)
        detail_label.setObjectName("muted")
        box.addWidget(title_label)
        box.addWidget(detail_label)
        return box, title_label, detail_label

    def _metric_card(self, index, accent):
        card = QFrame()
        card.setObjectName("metricCard")
        box = QVBoxLayout(card)
        box.setContentsMargins(18, 16, 18, 16)
        box.setSpacing(8)
        caption = QLabel()
        caption.setObjectName("metricCaption")
        number = QLabel("0")
        number.setObjectName("metricValue")
        number.setStyleSheet(f"color: {accent};")
        note = QLabel()
        note.setObjectName("mutedSmall")
        box.addWidget(caption)
        box.addWidget(number)
        box.addWidget(note)
        self.metric_captions.append(caption)
        self.metric_numbers.append(number)
        self.metric_notes.append(note)
        return card

    def _dashboard_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 20, 4, 4)
        layout.setSpacing(20)
        self.dashboard_heading_box, self.dashboard_heading, self.dashboard_detail = self._heading("", "")
        layout.addLayout(self.dashboard_heading_box)
        metrics = QHBoxLayout()
        metrics.setSpacing(14)
        self.metric_captions, self.metric_numbers, self.metric_notes = [], [], []
        for index, color in enumerate(("#14b8a6", "#f43f5e", "#3b82f6", "#8b5cf6")):
            metrics.addWidget(self._metric_card(index, color))
        layout.addLayout(metrics)
        self.alert_panel = QGroupBox()
        panel_layout = QVBoxLayout(self.alert_panel)
        panel_layout.setContentsMargins(14, 18, 14, 14)
        self.alert_table = self._make_table(5)
        self.alert_table.setRowCount(1)
        layout.addWidget(self.alert_panel, 1)
        panel_layout.addWidget(self.alert_table)
        return page

    def _network_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 20, 4, 4)
        layout.setSpacing(16)
        self.network_heading_box, self.network_heading, self.network_detail = self._heading("", "")
        layout.addLayout(self.network_heading_box)
        self.monitor_panel = QGroupBox()
        controls = QHBoxLayout(self.monitor_panel)
        controls.setContentsMargins(16, 20, 16, 16)
        controls.setSpacing(10)
        self.start_btn = QPushButton()
        self.start_btn.setObjectName("primaryButton")
        self.stop_btn = QPushButton()
        self.stop_btn.setObjectName("secondaryButton")
        self.stop_btn.setEnabled(False)
        self.start_btn.clicked.connect(self._start_monitoring)
        self.stop_btn.clicked.connect(self._stop_monitoring)
        controls.addWidget(self.start_btn)
        controls.addWidget(self.stop_btn)
        controls.addStretch()
        self.monitor_hint = QLabel()
        self.monitor_hint.setObjectName("muted")
        controls.addWidget(self.monitor_hint)
        layout.addWidget(self.monitor_panel)
        self.log_panel = QGroupBox()
        log_layout = QVBoxLayout(self.log_panel)
        log_layout.setContentsMargins(14, 18, 14, 14)
        self.live_log = QTextEdit()
        self.live_log.setReadOnly(True)
        log_layout.addWidget(self.live_log)
        layout.addWidget(self.log_panel, 1)
        return page

    def _scanner_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 20, 4, 4)
        layout.setSpacing(16)
        self.scanner_heading_box, self.scanner_heading, self.scanner_detail = self._heading("", "")
        layout.addLayout(self.scanner_heading_box)
        self.scan_panel = QGroupBox()
        panel_layout = QVBoxLayout(self.scan_panel)
        panel_layout.setContentsMargins(16, 20, 16, 16)
        path_row = QHBoxLayout()
        self.path_edit = QLineEdit()
        self.path_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.browse_btn = QPushButton()
        self.browse_btn.setObjectName("secondaryButton")
        self.browse_btn.clicked.connect(self._browse)
        path_row.addWidget(self.path_edit, 1)
        path_row.addWidget(self.browse_btn)
        panel_layout.addLayout(path_row)
        actions = QHBoxLayout()
        self.scan_btn = QPushButton()
        self.scan_btn.setObjectName("primaryButton")
        self.scan_btn.clicked.connect(self._scan_path)
        self.quick_btn = QPushButton()
        self.quick_btn.setObjectName("secondaryButton")
        self.quick_btn.clicked.connect(self._quick_scan)
        self.full_scan_btn = QPushButton()
        self.full_scan_btn.setObjectName("secondaryButton")
        self.full_scan_btn.clicked.connect(self._full_scan)
        actions.addWidget(self.scan_btn)
        actions.addWidget(self.quick_btn)
        actions.addWidget(self.full_scan_btn)
        actions.addStretch()
        panel_layout.addLayout(actions)
        self.scan_steps = QHBoxLayout()
        self.scan_step_labels = []
        for _ in range(3):
            label = QLabel()
            label.setObjectName("scanStep")
            label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.scan_steps.addWidget(label)
            self.scan_step_labels.append(label)
        panel_layout.addLayout(self.scan_steps)
        self.scan_progress = QProgressBar()
        self.scan_progress.setRange(0, 100)
        self.scan_progress.setValue(0)
        self.scan_progress.setTextVisible(False)
        panel_layout.addWidget(self.scan_progress)
        layout.addWidget(self.scan_panel)
        self.results_panel = QGroupBox()
        results_layout = QVBoxLayout(self.results_panel)
        results_layout.setContentsMargins(14, 18, 14, 14)
        self.scan_table = self._make_table(5)
        results_layout.addWidget(self.scan_table)
        layout.addWidget(self.results_panel, 1)
        return page

    def _settings_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 20, 4, 4)
        layout.setSpacing(16)
        self.settings_heading_box, self.settings_heading, self.settings_detail = self._heading("", "")
        layout.addLayout(self.settings_heading_box)
        self.about_panel = QGroupBox()
        info = QVBoxLayout(self.about_panel)
        info.setContentsMargins(18, 20, 18, 18)
        name = QLabel("CyberShield")
        name.setObjectName("sectionTitle")
        info.addWidget(name)
        self.about_detail = QLabel()
        self.backend_label = QLabel()
        self.backend_note = QLabel()
        self.backend_note.setObjectName("muted")
        self.defender_status = QLabel()
        self.defender_status.setObjectName("muted")
        self.update_signatures_btn = QPushButton()
        self.update_signatures_btn.setObjectName("secondaryButton")
        self.update_signatures_btn.clicked.connect(self._update_signatures)
        info.addWidget(self.defender_status)
        info.addWidget(self.update_signatures_btn)
        info.addWidget(self.about_detail)
        info.addWidget(self.backend_label)
        info.addWidget(self.backend_note)
        layout.addWidget(self.about_panel)
        self.quarantine_panel = QGroupBox()
        quarantine_layout = QVBoxLayout(self.quarantine_panel)
        self.quarantine_table = self._make_table(4)
        quarantine_layout.addWidget(self.quarantine_table)
        layout.addWidget(self.quarantine_panel, 1)
        layout.addStretch()
        return page

    def _make_table(self, columns):
        table = QTableWidget(0, columns)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(38)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.setShowGrid(False)
        return table

    @staticmethod
    def _set_headers(table, headers):
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)

    @staticmethod
    def _set_item(table, row, column, value):
        item = QTableWidgetItem(str(value))
        table.setItem(row, column, item)

    def _set_connection_pulse(self, active):
        if active and self._connection_animation is None:
            animation = QPropertyAnimation(self._connection_effect, b"opacity", self)
            animation.setDuration(1100)
            animation.setKeyValueAt(0.0, 0.45)
            animation.setKeyValueAt(0.5, 1.0)
            animation.setKeyValueAt(1.0, 0.45)
            animation.setEasingCurve(QEasingCurve.Type.InOutSine)
            animation.setLoopCount(-1)
            animation.start()
            self._connection_animation = animation
        elif not active and self._connection_animation is not None:
            self._connection_animation.stop()
            self._connection_animation.deleteLater()
            self._connection_animation = None
            self._connection_effect.setOpacity(1.0)

    def _change_language(self, _index):
        self.language = self.language_picker.currentData()
        self._translate_ui()

    def _translate_ui(self):
        t = TEXT[self.language]
        rtl = self.language == "fa"
        self.setWindowTitle(t["window"])
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft if rtl else Qt.LayoutDirection.LeftToRight)
        for i, label in enumerate(t["tabs"]):
            self.tabs.setTabText(i, f"  {label}  ")
        self.language_picker.setItemText(0, TEXT["en"]["language"])
        self.language_picker.setItemText(1, TEXT["fa"]["language"])
        self.theme_picker.setItemText(0, t["dark"])
        self.theme_picker.setItemText(1, t["light"])
        online = getattr(self, "_backend_online", False)
        self.status_lbl.setText((t["monitoring"] if self.monitoring else t["offline"]) if online else t["disconnected"])
        dot_color = "#2dd4bf" if self.monitoring else ("#64748b" if online else "#f59e0b")
        self.status_dot.setStyleSheet(f"color: {dot_color};")
        self.footer_status.setText(t.get(self._footer_state, t["ready"]))
        self.footer_brand.setText(t["footer_brand"])
        self.backend_status.setText(t["connected"] if getattr(self, "_backend_online", False) else t["disconnected"])
        self.dashboard_heading.setText(t["dashboard"])
        self.dashboard_detail.setText(t["dashboard_detail"])
        for i in range(3):
            self.metric_captions[i].setText(t["metrics"][i])
            self.metric_notes[i].setText(t["metric_notes"][i] if getattr(self, "_backend_online", False) else t["disconnected"])
            self.metric_numbers[i].setText("?" if not getattr(self, "_backend_online", False) else self.metric_numbers[i].text())
        self.metric_captions[3].setText(t["last_scan"])
        self.metric_numbers[3].setText(self._last_scan_label or "?")
        self.metric_notes[3].setText(t["scan_waiting"] if self._last_scan_label is None else (t["scan_findings"] if self._last_scan_has_findings else t["scan_clean"]))
        self.alert_panel.setTitle(t["alerts"])
        self._set_headers(self.alert_table, t["columns_alert"])
        self._set_item(self.alert_table, 0, 0, "—")
        self._set_item(self.alert_table, 0, 1, t["empty_alert"])
        self._set_item(self.alert_table, 0, 2, "—")
        self._set_item(self.alert_table, 0, 3, "—")
        self._set_item(self.alert_table, 0, 4, t["empty_alert_detail"])
        self.network_heading.setText(t["network"])
        self.network_detail.setText(t["network_detail"])
        self.monitor_panel.setTitle(t["controls"])
        self.start_btn.setText(t["start"])
        self.stop_btn.setText(t["stop"])
        self.monitor_hint.setText(t["active"] if self.monitoring else t["stopped"])
        self.log_panel.setTitle(t["log"])
        self.live_log.setPlaceholderText(t["log_placeholder"])
        self.scanner_heading.setText(t["scanner"])
        self.scanner_detail.setText(t["scanner_detail"])
        self.scan_panel.setTitle(t["target"])
        self.path_edit.setPlaceholderText(t["path"])
        self.browse_btn.setText(t["browse"])
        self.scan_btn.setText(t["scan"])
        self.quick_btn.setText(t["quick"])
        self.full_scan_btn.setText(t["full_scan"])
        self.update_signatures_btn.setText(t["update_signatures"])
        self.results_panel.setTitle(t["results"])
        self._set_headers(self.scan_table, t["columns_scan"])
        self.quarantine_panel.setTitle(t["quarantine_title"])
        self._set_headers(self.quarantine_table, [t["last_scan"], t["path"], "SHA-256", t["action"]])
        for label, text in zip(self.scan_step_labels, (t["step_select"], t["step_scan"], t["step_results"])):
            label.setText(text)
        self._set_scan_step(1 if self._scan_active else (2 if self._last_scan_label is not None else 0))
        self.settings_heading.setText(t["settings"])
        self.settings_detail.setText(t["settings_detail"])
        self.about_panel.setTitle(t["about"])
        self.about_detail.setText(t["about_detail"])
        self.backend_label.setText(t["backend"])
        self.backend_note.setText(t["backend_note"])
        self.defender_status.setText(self._defender_status_text(t))
        if self._cached_events:
            self._render_events(self._cached_events)
        if getattr(self, "_quarantine_items", None) is not None:
            self._render_quarantine(self._quarantine_items)

    def _apply_theme(self):
        dark = self.theme == "dark"
        c = ({"bg": "#0b1120", "panel": "#111c2e", "inner": "#0c1423", "tab": "#0f1728",
              "border": "#26354d", "text": "#dbe5f2", "strong": "#f1f5f9", "muted": "#8291a8",
              "header": "#17243a", "alt": "#101b2d", "accent": "#14b8a6", "accent_hover": "#0d9488",
              "button": "#17243a", "button_hover": "#22334d", "select": "#0f766e"} if dark else
             {"bg": "#f3f6fb", "panel": "#ffffff", "inner": "#f8fafc", "tab": "#ffffff",
              "border": "#d8e1ed", "text": "#253247", "strong": "#101828", "muted": "#66758b",
              "header": "#eaf0f7", "alt": "#f3f7fb", "accent": "#0f766e", "accent_hover": "#115e59",
              "button": "#edf2f8", "button_hover": "#dce6f1", "select": "#0f766e"})
        self.setStyleSheet(f"""
            QWidget#appRoot {{ background: {c['bg']}; color: {c['text']}; font-family: 'Segoe UI'; font-size: 10pt; }}
            QLabel {{ color: {c['text']}; }}
            QLabel#brandTitle {{ color: {c['strong']}; font-size: 19pt; font-weight: 800; letter-spacing: 2px; }}
            QLabel#eyebrow, QLabel#footerText {{ color: {c['muted']}; font-size: 8pt; font-weight: 700; letter-spacing: 1px; }}
            QLabel#statusText {{ color: {c['muted']}; font-weight: 600; }}
            QLabel#statusDot {{ color: {c['muted']}; font-size: 12pt; }}
            QLabel#pageTitle {{ color: {c['strong']}; font-size: 19pt; font-weight: 700; }}
            QLabel#muted, QLabel#mutedSmall {{ color: {c['muted']}; }}
            QLabel#mutedSmall, QLabel#metricCaption {{ font-size: 8pt; }}
            QLabel#metricCaption {{ color: {c['muted']}; font-weight: 700; letter-spacing: 1px; }}
            QLabel#metricValue {{ font-size: 27pt; font-weight: 700; }}
            QLabel#sectionTitle {{ color: {c['strong']}; font-size: 13pt; font-weight: 700; }}
            QLabel#backendStatus {{ color: {c['muted']}; font-size: 8pt; font-weight: 600; }}
            QLabel#scanStep {{ background: {c['inner']}; color: {c['muted']}; border: 1px solid {c['border']}; border-radius: 7px; padding: 8px; font-weight: 600; }}
            QLabel#scanStep[active="true"] {{ background: {c['select']}; color: #ffffff; border-color: {c['accent']}; }}
            QTabWidget::pane {{ border: 1px solid {c['border']}; background: {c['tab']}; border-radius: 10px; }}
            QTabBar::tab {{ background: transparent; color: {c['muted']}; padding: 12px 17px; margin-right: 5px; border-bottom: 2px solid transparent; font-weight: 600; }}
            QTabBar::tab:selected {{ color: {c['accent']}; border-bottom: 2px solid {c['accent']}; }}
            QTabBar::tab:hover:!selected {{ color: {c['text']}; }}
            QFrame#metricCard, QGroupBox {{ background: {c['panel']}; border: 1px solid {c['border']}; border-radius: 10px; }}
            QGroupBox {{ color: {c['text']}; font-weight: 700; margin-top: 8px; padding-top: 8px; }}
            QGroupBox::title {{ subcontrol-origin: margin; left: 14px; padding: 0 5px; }}
            QComboBox {{ background: {c['button']}; color: {c['text']}; border: 1px solid {c['border']}; border-radius: 7px; padding: 7px 10px; min-width: 88px; }}
            QComboBox QAbstractItemView {{ background: {c['panel']}; color: {c['text']}; selection-background-color: {c['select']}; }}
            QPushButton {{ padding: 10px 16px; border-radius: 7px; font-weight: 700; }}
            QPushButton#primaryButton {{ background: {c['select']}; color: #ffffff; border: 1px solid {c['accent']}; }}
            QPushButton#primaryButton:hover {{ background: {c['accent_hover']}; }}
            QPushButton#secondaryButton {{ background: {c['button']}; color: {c['text']}; border: 1px solid {c['border']}; }}
            QPushButton#secondaryButton:hover {{ background: {c['button_hover']}; }}
            QPushButton:disabled {{ background: {c['header']}; color: {c['muted']}; border-color: {c['border']}; }}
            QLineEdit, QTextEdit, QTableWidget {{ background: {c['inner']}; color: {c['text']}; border: 1px solid {c['border']}; border-radius: 7px; padding: 8px; }}
            QLineEdit:focus, QTextEdit:focus {{ border: 1px solid {c['accent']}; }}
            QTableWidget {{ alternate-background-color: {c['alt']}; padding: 3px; }}
            QHeaderView::section {{ background: {c['header']}; color: {c['muted']}; border: none; padding: 10px 8px; font-weight: 700; }}
            QProgressBar {{ background: {c['inner']}; border: 1px solid {c['border']}; border-radius: 4px; min-height: 8px; }}
            QProgressBar::chunk {{ background: {c['accent']}; border-radius: 4px; }}
        """)

    def _change_theme(self, _index):
        self.theme = self.theme_picker.currentData()
        self._apply_theme()

    def _animate_tab(self, index):
        if index < 0:
            return
        page = self.tabs.widget(index)
        effect = QGraphicsOpacityEffect(page)
        page.setGraphicsEffect(effect)
        animation = QPropertyAnimation(effect, b"opacity", self)
        animation.setDuration(220)
        animation.setStartValue(0.62)
        animation.setEndValue(1.0)
        animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        animation.finished.connect(lambda p=page, a=animation: self._finish_fade(p, a))
        animation.start()
        self._animations.append(animation)

    def _finish_fade(self, page, animation):
        page.setGraphicsEffect(None)
        if animation in self._animations:
            self._animations.remove(animation)
        animation.deleteLater()

    def _set_scan_step(self, active):
        for index, label in enumerate(self.scan_step_labels):
            label.setProperty("active", "true" if index == active else "false")
            label.style().unpolish(label)
            label.style().polish(label)

    def _launch_worker(self, key, endpoint, method="GET", payload=None):
        if key in self._workers:
            return
        worker = ApiWorker(key, self.api_base + endpoint, method, payload, self)
        worker.completed.connect(self._on_api_complete)
        worker.finished.connect(lambda k=key: self._workers.pop(k, None))
        self._workers[key] = worker
        worker.start()

    def _poll_stats(self):
        self._launch_worker("stats", "/api/network/stats")

    def _poll_protection(self):
        self._launch_worker("protection", "/api/protection/status")
        self._launch_worker("quarantine_list", "/api/protection/quarantine")

    def _defender_status_text(self, t):
        status = getattr(self, "_defender_status", None)
        if status is None:
            return t["defender_unavailable"]
        if not status.get("available"):
            return t["defender_unavailable"]
        return t["defender_protected"] if status.get("realtime_protected") else t["defender_off"]

    def _on_api_complete(self, key, result, error):
        t = TEXT[self.language]
        if key == "stats":
            self._backend_online = not bool(error) and isinstance(result, dict)
            if not self._backend_online:
                for i in range(3):
                    self.metric_numbers[i].setText("\u2014")
                    self.metric_notes[i].setText(t["disconnected"])
                self.backend_status.setText(t["disconnected"])
                self.monitoring = False
                self.status_lbl.setText(t["disconnected"])
                self.status_dot.setStyleSheet("color: #f59e0b;")
                self._set_connection_pulse(False)
                return
            stats = result.get("stats", {})
            self.metric_numbers[0].setText(str(stats.get("total_events", "?")))
            flagged = stats.get("flagged_ips", [])
            self.metric_numbers[1].setText(str(len(flagged)) if isinstance(flagged, list) else "?")
            self.metric_numbers[2].setText(str(stats.get("total_connections", "?")))
            self.metric_notes[0].setText(t["connected"])
            self.metric_notes[1].setText(", ".join(flagged[:2]) if flagged else t["metric_notes"][1])
            self.metric_notes[2].setText(t["connected"])
            self.backend_status.setText(t["connected"])
            self.monitoring = bool(result.get("monitoring", False))
            self.start_btn.setEnabled(not self.monitoring)
            self.stop_btn.setEnabled(self.monitoring)
            self.status_lbl.setText(t["monitoring"] if self.monitoring else t["offline"])
            self.monitor_hint.setText(t["active"] if self.monitoring else t["stopped"])
            self._set_connection_pulse(self.monitoring)
            self._render_events(result.get("recent_events", []))
        elif key in ("start", "stop"):
            if error:
                QMessageBox.warning(self, "CyberShield", error)
            self._poll_stats()
        elif key == "protection":
            self._defender_status = result if not error else {"available": False, "error": error}
            self.defender_status.setText(self._defender_status_text(t))
        elif key == "update":
            if error:
                QMessageBox.warning(self, "CyberShield", error)
            else:
                QMessageBox.information(self, "CyberShield", t["update_done"])
                self._poll_protection()
        elif key == "quarantine_list":
            if not error:
                self._quarantine_items = result.get("items", [])
                self._render_quarantine(self._quarantine_items)
        elif key == "quarantine":
            if error:
                QMessageBox.warning(self, "CyberShield", error)
            else:
                QMessageBox.information(self, "CyberShield", t["quarantine_done"])
                self._poll_protection()
        elif key.startswith("restore_"):
            if error:
                QMessageBox.warning(self, "CyberShield", error)
            else:
                QMessageBox.information(self, "CyberShield", t["restored"])
                self._poll_protection()
        elif key in ("scan", "quick_scan", "full_scan"):
            self._scan_active = False
            self.scan_btn.setEnabled(True)
            self.quick_btn.setEnabled(True)
            self.full_scan_btn.setEnabled(True)
            self.scan_progress.setRange(0, 100)
            self.scan_progress.setValue(100)
            self._set_scan_step(2)
            if error:
                self.scan_progress.setValue(0)
                self._set_scan_step(0)
                self._footer_state = "disconnected"
                self.footer_status.setText(t["disconnected"])
                QMessageBox.warning(self, "CyberShield", error)
                return
            self._show_scan_results(result or {})

    def _render_events(self, events):
        t = TEXT[self.language]
        events = list(events or [])
        self._cached_events = events
        self.alert_table.setRowCount(max(1, len(events)))
        if not events:
            values = ["?", t["empty_alert"], "?", "?", t["empty_alert_detail"]]
            for col, value in enumerate(values): self._set_item(self.alert_table, 0, col, value)
            return
        for row, event in enumerate(reversed(events[-20:])):
            timestamp = str(event.get("timestamp", ""))[:19].replace("T", " ")
            level = event.get("threat_level", "unknown")
            values = [timestamp or "?", event.get("event_type", "Event"), event.get("src_ip", "?"),
                      getattr(level, "value", level), event.get("description", "")]
            for col, value in enumerate(values): self._set_item(self.alert_table, row, col, value)
            colors = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#3b82f6", "safe": "#10b981"}
            self.alert_table.item(row, 3).setForeground(QColor(colors.get(str(level).lower(), "#64748b")))

    def _show_scan_results(self, result):
        records = result.get("results", [])
        self.scan_table.setRowCount(max(1, len(records)))
        review_required = result.get("scan_status") == "review_required"
        if not records:
            message = TEXT[self.language]["scan_review"] if review_required else TEXT[self.language]["no_findings"]
            self._set_item(self.scan_table, 0, 0, message)
            details = "; ".join(result.get("engine_output", [])) if review_required else "?"
            self._set_item(self.scan_table, 0, 1, details)
            for col in range(2, self.scan_table.columnCount()): self._set_item(self.scan_table, 0, col, "?")
            self._last_scan_label = "!" if review_required else "OK"
            self._last_scan_has_findings = review_required
        else:
            for row, record in enumerate(records):
                values = [record.get("file_path", "?"), record.get("threat_level", "unknown"),
                          "; ".join(record.get("threats", [])), record.get("sha256", "?")]
                for col, value in enumerate(values): self._set_item(self.scan_table, row, col, value)
                action = QPushButton(TEXT[self.language]["quarantine"])
                action.setObjectName("secondaryButton")
                action.clicked.connect(lambda _checked=False, target=record.get("file_path", ""): self._confirm_quarantine(target))
                self.scan_table.setCellWidget(row, 4, action)
            self._last_scan_label = str(len(records))
            self._last_scan_has_findings = True
        self._translate_ui()
        self._footer_state = "scan_review" if review_required else ("scan_findings" if records else "scan_clean")
        self.footer_status.setText(TEXT[self.language][self._footer_state])

    def _start_monitoring(self):
        self.start_btn.setEnabled(False)
        self._launch_worker("start", "/api/network/start", "POST", {})

    def _stop_monitoring(self):
        self.stop_btn.setEnabled(False)
        self._launch_worker("stop", "/api/network/stop", "POST", {})

    def _browse(self):
        path = QFileDialog.getExistingDirectory(self, TEXT[self.language]["browse"])
        if path:
            self.path_edit.setText(path)

    def _scan_path(self):
        if not self.path_edit.text().strip():
            t = TEXT[self.language]
            QMessageBox.information(self, t["pick_path"], t["pick_path_detail"])
            self.path_edit.setFocus()
            return
        self._run_scan()

    def _quick_scan(self):
        self._run_scan(mode="quick")

    def _full_scan(self):
        t = TEXT[self.language]
        choice = QMessageBox.question(self, "CyberShield", t["full_scan_confirm"], QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        if choice == QMessageBox.StandardButton.Yes:
            self._run_scan(mode="full")

    def _update_signatures(self):
        self.backend_status.setText(TEXT[self.language]["update_running"])
        self._launch_worker("update", "/api/protection/update", "POST", {})

    def _confirm_quarantine(self, path):
        if not path:
            return
        t = TEXT[self.language]
        choice = QMessageBox.question(self, "CyberShield", f"{t['quarantine_confirm']}\n\n{path}", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        if choice == QMessageBox.StandardButton.Yes:
            self._launch_worker("quarantine", "/api/protection/quarantine", "POST", {"path": path, "confirmed": True})

    def _render_quarantine(self, items):
        items = list(items or [])
        self.quarantine_table.setRowCount(max(1, len(items)))
        if not items:
            self._set_item(self.quarantine_table, 0, 0, TEXT[self.language]["quarantine_empty"])
            for column in range(1, self.quarantine_table.columnCount()):
                self._set_item(self.quarantine_table, 0, column, "?")
            return
        for row, item in enumerate(items):
            self._set_item(self.quarantine_table, row, 0, item.get("quarantined_at", ""))
            self._set_item(self.quarantine_table, row, 1, item.get("original_path", ""))
            self._set_item(self.quarantine_table, row, 2, item.get("sha256", ""))
            restore = QPushButton(TEXT[self.language]["restore"])
            restore.setObjectName("secondaryButton")
            restore.clicked.connect(lambda _checked=False, item_id=item.get("id", ""): self._confirm_restore(item_id))
            self.quarantine_table.setCellWidget(row, 3, restore)

    def _confirm_restore(self, item_id):
        t = TEXT[self.language]
        choice = QMessageBox.question(self, "CyberShield", t["restore_confirm"], QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        if choice == QMessageBox.StandardButton.Yes:
            self._launch_worker(f"restore_{item_id}", f"/api/protection/quarantine/{item_id}/restore", "POST", {"confirmed": True})

    def _run_scan(self, quick=False, mode=None):
        if self._scan_active:
            return
        self.scan_table.setRowCount(0)
        self._scan_active = True
        self.scan_btn.setEnabled(False)
        self.quick_btn.setEnabled(False)
        self.full_scan_btn.setEnabled(False)
        self._set_scan_step(1)
        self.scan_progress.setRange(0, 0)
        if quick:
            mode = "quick"
        mode = mode or "custom"
        key = "full_scan" if mode == "full" else ("quick_scan" if mode == "quick" else "scan")
        payload = {"mode": mode}
        if mode == "custom":
            payload["path"] = self.path_edit.text().strip()
        self._launch_worker(key, "/api/protection/scan", "POST", payload)



if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())
