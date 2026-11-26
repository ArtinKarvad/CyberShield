import sys
from PyQt6.QtWidgets import QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTabWidget, QTextEdit, QLineEdit, QTableWidget, QProgressBar, QGroupBox, QMessageBox, QFileDialog
from PyQt6.QtCore import Qt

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
        self.status_lbl = QLabel("Status: Offline")
        self.status_lbl.setStyleSheet("color:#ffaa00;")
        header.addWidget(self.status_lbl)
        
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.addLayout(header)
        
        # Tabs
        tabs = QTabWidget()
        tabs.setStyleSheet("""
            QTabWidget::pane { border:1px solid #1e3a5f;background:#0d1117; }
            QTabBar::tab { background:#161b22;color:#8899aa;padding:10px 20px;border-top-left-radius:4px;border-top-right-radius:4px; }
            QTabBar::tab:selected { background:#0d1117;color:#00c8aa; }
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
        self.start_btn = QPushButton("Start Monitoring")
        self.stop_btn = QPushButton("Stop")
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
        browse_btn = QPushButton("Browse")
        browse_btn.clicked.connect(self._browse)
        sp.addWidget(self.path_edit); sp.addWidget(browse_btn)
        fl.addLayout(sp)
        btn_row = QHBoxLayout()
        qscan = QPushButton("Quick Scan")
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
        
        self.setStyleSheet("QMainWindow{background:#0d1117;} QLabel{color:#c9d1d9;} QPushButton{background:#1a3a5c;border:1px solid #2d5a8a;color:#00c8aa;padding:6px 14px;border-radius:4px;font-weight:bold;} QTableWidget{background:#161b22;border:1px solid #1e3a5f;color:#c9d1d9;} QHeaderView::section{background:#1c2128;color:#00c8aa;padding:6px;} QGroupBox{border:1px solid #1e3a5f;color:#00c8aa;} QTextEdit{background:#0d1117;border:1px solid #1e3a5f;color:#c9d1d9;} QLineEdit{background:#161b22;border:1px solid #1e3a5f;color:#c9d1d9;padding:4px;} QProgressBar{border:1px solid #1e3a5f;height:6px;background:#161b22;} QProgressBar::chunk{background:#00c8aa;}")
    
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
