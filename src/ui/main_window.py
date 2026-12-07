from PySide6.QtCore import QSize
from src.ui.common import ui_icon
from PySide6.QtWidgets import QHBoxLayout, QListWidget, QMainWindow, QStackedWidget, QWidget, QLabel, QVBoxLayout, QFrame, QScrollArea

from src.ui.connection_page import ConnectionPage
from src.ui.receiver_page import ReceiverPage
from src.ui.sender_page import SenderPage
from src.utils.config import APP_NAME


class MainWindow(QMainWindow):
    def __init__(self, inbox="received"):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(ui_icon("shield"))
        self.resize(1200, 740)
        self.setMinimumSize(780, 480)
        from pathlib import Path
        self.setStyleSheet((Path(__file__).resolve().parents[2] / "assets/styles/dark.qss").read_text(encoding="utf-8"))
        self.connection = ConnectionPage()
        self.sender = SenderPage()
        self.receiver = ReceiverPage(inbox)
        self.connection.peer_ready.connect(self.sender.set_peer)
        self.connection.peer_invalidated.connect(self.sender.clear_peer)

        central = QWidget()
        layout = QHBoxLayout(central)
        menu = QListWidget()
        menu.setObjectName("navigation")
        menu.setSpacing(6)
        menu.setIconSize(QSize(23, 23))
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(238)
        side = QVBoxLayout(sidebar)
        brand = QLabel(APP_NAME)
        brand.setObjectName("brand")
        subtitle = QLabel("COMUNICACIÓN SEGURA")
        subtitle.setObjectName("muted")
        brand_row = QHBoxLayout()
        mark = QLabel()
        mark.setPixmap(ui_icon("shield").pixmap(32, 32))
        brand_row.addWidget(mark)
        brand_row.addWidget(brand, 1)
        side.addLayout(brand_row)
        side.addWidget(subtitle)
        side.addSpacing(24)
        side.addWidget(menu, 1)
        footer = QLabel("TCP  /  PUNTO A PUNTO")
        footer.setObjectName("muted")
        side.addWidget(footer)
        pages = QStackedWidget()
        for title, page in (("Conexión", self.connection), ("Enviar", self.sender), ("Recibir", self.receiver)):
            menu.addItem(title)
            icons = {"Conexión": "network", "Enviar": "send", "Recibir": "receive"}
            menu.item(menu.count()-1).setIcon(ui_icon(icons[title]))
            scroll = QScrollArea()
            scroll.setObjectName("pageScroll")
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setWidget(page)
            pages.addWidget(scroll)
        menu.currentRowChanged.connect(pages.setCurrentIndex)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(20)
        layout.addWidget(sidebar)
        layout.addWidget(pages, 1)
        self.setCentralWidget(central)
        menu.setCurrentRow(0)

    def closeEvent(self, event):
        self.receiver.shutdown()
        super().closeEvent(event)
