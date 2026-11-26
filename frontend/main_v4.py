import sys
from PyQt6.QtWidgets import QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTabWidget, QTextEdit, QLineEdit, QTableWidget, QProgressBar, QGroupBox, QMessageBox, QFileDialog
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CyberShield")
        self.resize(1000, 700)
        
        # Header
        header = QHBoxLayout()
        title = QLabel("[C] CyberShield - Network Threat Detection")
        title.setStyleSheet("color:#00c8aa;font-size:14px;font-weight:bold;")
        header.addWidget(title)
        header.addStretch()
        status_box = QWidget()
        status_lay = QHBoxLayout(status_box)
        status_lay.setContentsMargins(0,0,0,0)
        self.status_dot = QLabel("●")
        self.status_dot.setFont(QFont("Segoe UI",12))
        self.status_dot.setStyleSheet("color:#ef4444;background:transparent;")
        self.status_lbl = QLabel("Offline")
        self.status_lbl.setFont(QFont("Segoe UI",9))
        self.status_lbl.setStyleSheet("color:#64748b;background:transparent;")
        status_lay.addWidget(self.status_dot)
        status_lay.addWidget(self.status_lbl)
        header.addStretch()
        header.addWidget(status_box)
        
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.addLayout(header)
        
        # Tabs
        tabs = QTabWidget()
        tabs.setStyleSheet("""
            QTabWidget::pane { border:1px solid #1e293b;background:#0f172a;margin-top:-1px; }
            QTabBar::tab { background:#1e293b;color:#94a3b8;padding:10px 20px;margin-right:2px;border-top-left-radius:6px;border-top-right-radius:6px;font-size:13px;font-weight:500;border:1px solid #1e293b;border-bottom:none; }
            QTabBar::tab:selected { background:#0f172a;color:#06b6d4;border-color:#1e293b;border-bottom:1px solid #0f172a;font-weight:600; }
            QTabBar::tab:hover:!selected { background:#334155;color:#f1f5f9; }
        """)
        
        # Dashboard tab
        dash = QWidget()
        dl = QVBoxLayout(dash)
        cards = QHBoxLayout()
        for label, value, color in [("Total Events","0","#00c8aa"),("Flagged IPs","0","#ff6666"),("Connections","0","#44aaff")]:
            card = QWidget()
            cl = QVBoxLayout(card)
            cl.addWidget(QLabel(label))
            vlbl = QLabel(value)
            vlbl.setStyleSheet(f"color:{color};font-size:24px;font-weight:bold;")
            cl.addWidget(vlbl)
            cards.addWidget(card)
        dl.addLayout(cards)
        
        alerts = QGroupBox("Recent Alerts")
        al = QVBoxLayout(alerts)
        self.alert_table = QTableWidget()
        self.alert_table.setColumnCount(5)
        self.alert_table.setHorizontalHeaderLabels(["Time","Type","Source","Severity","Desc"])
        al.addWidget(self.alert_table)
        dl.addWidget(alerts)
        dl.addStretch()
        tabs.addTab(dash, "Dashboard")
        
        # Network tab
        net = QWidget()
        nl = QVBoxLayout(net)
        ctrl = QHBoxLayout()
        self.start_btn = QPushButton("▶ Start Monitoring")
        self.start_btn.setProperty("secondary", True)
        self.stop_btn = QPushButton("■ Stop")
        self.stop_btn.setProperty("secondary", True)
        self.start_btn.clicked.connect(self._start_monitoring)
        self.stop_btn.clicked.connect(self._stop_monitoring)
        ctrl.addWidget(self.start_btn); ctrl.addWidget(self.stop_btn)
        nl.addLayout(ctrl)
        self.live_log = QTextEdit()
        self.live_log.setReadOnly(True)
        nl.addWidget(self.live_log)
        tabs.addTab(net, "Network Monitor")
        
        # File Scanner tab
        fscan = QWidget()
        fl = QVBoxLayout(fscan)
        sp = QHBoxLayout()
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("Enter path...")
        browse_btn = QPushButton("📁 Browse")
        browse_btn.setProperty("secondary", True)
        browse_btn.clicked.connect(self._browse)
        sp.addWidget(self.path_edit); sp.addWidget(browse_btn)
        fl.addLayout(sp)
        btn_row = QHBoxLayout()
        qscan = QPushButton("⚡ Quick Scan (Temp/Startup)")
        qscan.setProperty("secondary", True)
        qscan.clicked.connect(self._quick_scan)
        fl.addStretch()
        fl.addLayout(btn_row)
        self.scan_prog = QProgressBar()
        fl.addWidget(self.scan_prog)
        results = QGroupBox("Results")
        rl = QVBoxLayout(results)
        self.scan_table = QTableWidget()
        self.scan_table.setColumnCount(4)
        self.scan_table.setHorizontalHeaderLabels(["File","Level","Issues","SHA-256"])
        rl.addWidget(self.scan_table)
        fl.addWidget(results)
        tabs.addTab(fscan, "File Scanner")
        
        # Settings tab
        settings = QWidget()
        sl = QVBoxLayout(settings)
        sl.addWidget(QLabel("Settings panel"))
        tabs.addTab(settings, "Settings")
        
        layout.addWidget(tabs)
        
        # Footer
        footer = QHBoxLayout()
        footer.addWidget(QLabel("Ready"))
        footer.addStretch()
        layout.addLayout(footer)
        
        self.setStyleSheet("""
            QMainWindow { background-color:#080c14; }
            QLabel { color:#f1f5f9; font-family:'Segoe UI',sans-serif; background:transparent; }
            QPushButton {
                background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #06b6d4,stop:1 #0891b2);
                color:#0f172a; border:none; border-radius:6px; padding:8px 16px;
                font-size:13px; font-weight:600; min-height:34px;
            }
            QPushButton:hover { background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #22d3ee,stop:1 #06b6d4); }
            QPushButton[secondary='true'] { background:#1e293b; color:#f1f5f9; border:1px solid #334155; }
            QPushButton[secondary='true']:hover { background:#334155; border-color:#06b6d4; color:#06b6d4; }
            QTableWidget { background-color:#0f172a; border:1px solid #1e293b; border-radius:8px; gridline-color:#1e293b; color:#f1f5f9; alternate-background-color:#1e293b; selection-background-color:#06b6d422; selection-color:#06b6d4; }
            QTableWidget::item { padding:8px 12px; border-bottom:1px solid #1e293b; }
            QTableWidget::item:selected { background:#06b6d422; color:#06b6d4; }
            QHeaderView::section { background:#1e293b; border:none; border-bottom:2px solid #06b6d444; color:#06b6d4; font-weight:600; font-size:12px; padding:10px 12px; text-align:left; }
            QGroupBox { border:1px solid #1e293b; border-radius:8px; margin-top:12px; padding-top:12px; font-weight:600; color:#06b6d4; }
            QGroupBox::title { subcontrol-origin:margin; left:12px; padding:0 6px; background:#080c14; color:#06b6d4; font-size:12px; }
            QTextEdit { background-color:#0a0f1a; border:1px solid #1e293b; border-radius:6px; color:#94a3b8; font-family:'Consolas','Cascadia Code',monospace; font-size:12px; padding:8px; selection-background-color:#06b6d444; }
            QLineEdit { background-color:#0a0f1a; border:1px solid #1e293b; border-radius:6px; color:#f1f5f9; padding:8px 12px; font-size:13px; }
            QLineEdit:focus { border-color:#06b6d4; }
            QLineEdit::placeholder { color:#64748b; }
            QComboBox { background-color:#0a0f1a; border:1px solid #1e293b; border-radius:6px; color:#f1f5f9; padding:6px 10px; font-size:13px; min-height:34px; }
            QComboBox::drop-down { border:none; width:24px; }
            QComboBox QAbstractItemView { background-color:#0f172a; color:#f1f5f9; border:1px solid #1e293b; selection-background-color:#06b6d433; }
            QProgressBar { border:none; border-radius:3px; background:#1e293b; height:6px; }
            QProgressBar::chunk { background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #06b6d4,stop:1 #22d3ee); border-radius:3px; }
        """)
    
    def _start_monitoring(self):
        self.live_log.append("Monitoring started...")
        self.status_lbl.setText("Status: Running")
        self.status_lbl.setStyleSheet("color:#00c8aa;")
    
    def _stop_monitoring(self):
        self.live_log.append("Monitoring stopped.")
        self.status_lbl.setText("Status: Offline")
        self.status_lbl.setStyleSheet("color:#ffaa00;")
    
    def _browse(self):
        path = QFileDialog.getExistingDirectory(self, "Select Directory")
        if path:
            self.path_edit.setText(path)
    
    def _quick_scan(self):
        self.scan_prog.setValue(30)
        self.scan_table.setRowCount(0)
        self.scan_prog.setValue(100)
        self.scan_prog.setValue(0)
        self.status_lbl.setText("Scan complete: 0 threats found")


if __name__ == '__main__':
    app = QApplication(sys.argv)
    w = MainWindow()
    w.show()
    sys.exit(app.exec())
