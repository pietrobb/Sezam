"""Import Wizard GUI — import entries from various password manager formats.

Spec 10.1: Format selection, file picker, preview, tier assignment,
conflict handling, progress bar.

Supported formats:
  - CSV (Sezam format)
  - KeePass (.kdbx)
  - Bitwarden (JSON)
  - 1Password (.1pux)
  - Plaintext (an entry in one line, or a name with its fields below)
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt, QThread, Signal, Slot
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .background import track as track_worker
from ..importers import ImportStopped, import_items, read_items
from .styles import COLORS


# ── Format definitions ──

FORMATS = {
    "csv": {
        "label": "CSV (Sezam format)",
        "extensions": "CSV Files (*.csv)",
        "description": "Sezam CSV with columns: folder, name, field_key, field_value, sensitive, tier",
    },
    "keepass": {
        "label": "KeePass (.kdbx)",
        "extensions": "KeePass Files (*.kdbx)",
        "description": "KeePass .kdbx database file (requires pykeepass)",
    },
    "bitwarden": {
        "label": "Bitwarden (JSON)",
        "extensions": "JSON Files (*.json)",
        "description": "Bitwarden JSON export file",
    },
    "1password": {
        "label": "1Password (.1pux)",
        "extensions": "1Password Export Files (*.1pux)",
        "description": "1Password .1pux export archive",
    },
    "plaintext": {
        "label": "Plaintext",
        "extensions": "Text Files (*.txt);;All Files (*)",
        "description": "One entry per line as name:username:password, or a name with \"field: value\" lines below it",
    },
}


# ── Import worker ──

class _ImportWorker(QThread):
    """Background import thread."""

    finished = Signal(object, str)  # the report (None: the import stopped), why it stopped

    def __init__(self, vault, items: list[dict], tier: Optional[int], conflict_mode: str):
        super().__init__()
        self._import = vault, items, tier, conflict_mode

    def run(self):
        try:
            self.finished.emit(import_items(*self._import), "")
        except ImportStopped as e:
            self.finished.emit(None, str(e))


# ── Main wizard dialog ──

class ImportWizardDialog(QDialog):
    """Multi-step import wizard with format selection, file picker,
    preview, and progress.
    """

    def __init__(self, vault=None, parent=None):
        super().__init__(parent)
        self._vault = vault
        self._file_path: Optional[str] = None
        self._items: list[dict] = []
        self._worker: Optional[_ImportWorker] = None

        self.setWindowTitle("Import Entries")
        self.setMinimumSize(720, 520)
        self.resize(800, 580)

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # Header
        header = QWidget()
        header.setFixedHeight(56)
        header.setStyleSheet(
            f"background: {COLORS['bg_panel']}; "
            f"border-bottom: 1px solid {COLORS['border']};"
        )
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(20, 0, 20, 0)
        self._title_label = QLabel("Import Entries")
        self._title_label.setStyleSheet(
            f"font-size: 16px; font-weight: bold; color: {COLORS['text']};"
        )
        h_layout.addWidget(self._title_label)
        h_layout.addStretch()
        main_layout.addWidget(header)

        # Stacked pages
        self._stack = QStackedWidget()
        main_layout.addWidget(self._stack, 1)

        self._setup_page_format()
        self._setup_page_preview()
        self._setup_page_progress()

        # Footer with navigation buttons
        footer = QWidget()
        footer.setFixedHeight(56)
        footer.setStyleSheet(
            f"background: {COLORS['bg_panel']}; "
            f"border-top: 1px solid {COLORS['border']};"
        )
        f_layout = QHBoxLayout(footer)
        f_layout.setContentsMargins(20, 0, 20, 0)

        self._cancel_btn = QPushButton("Cancel")
        self._cancel_btn.clicked.connect(self.reject)
        f_layout.addWidget(self._cancel_btn)

        f_layout.addStretch()

        self._back_btn = QPushButton("Back")
        self._back_btn.setVisible(False)
        self._back_btn.clicked.connect(self._go_back)
        f_layout.addWidget(self._back_btn)

        self._next_btn = QPushButton("Next")
        self._next_btn.setProperty("cssClass", "accent")
        self._next_btn.clicked.connect(self._go_next)
        f_layout.addWidget(self._next_btn)

        main_layout.addWidget(footer)

    # ---- Page 1: Format Selection + File Picker ----

    def _setup_page_format(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        # Format selection
        fmt_label = QLabel("Select import format:")
        fmt_label.setStyleSheet(f"color: {COLORS['text']}; font-size: 14px; font-weight: 600;")
        layout.addWidget(fmt_label)

        self._format_combo = QComboBox()
        for fmt_id, fmt_info in FORMATS.items():
            self._format_combo.addItem(fmt_info["label"], fmt_id)
        self._format_combo.currentIndexChanged.connect(self._on_format_changed)
        layout.addWidget(self._format_combo)

        self._format_desc = QLabel(FORMATS["csv"]["description"])
        self._format_desc.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 12px;")
        self._format_desc.setWordWrap(True)
        layout.addWidget(self._format_desc)

        layout.addSpacing(8)

        # File picker
        file_label = QLabel("Select file to import:")
        file_label.setStyleSheet(f"color: {COLORS['text']}; font-size: 14px; font-weight: 600;")
        layout.addWidget(file_label)

        file_row = QHBoxLayout()
        self._file_input = QLineEdit()
        self._file_input.setPlaceholderText("No file selected")
        self._file_input.setReadOnly(True)
        file_row.addWidget(self._file_input, 1)

        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self._browse_file)
        file_row.addWidget(browse_btn)
        layout.addLayout(file_row)

        layout.addSpacing(8)

        # KeePass password (only shown for KeePass format)
        self._keepass_pw_label = QLabel("KeePass master password:")
        self._keepass_pw_label.setVisible(False)
        self._keepass_pw_label.setStyleSheet(f"color: {COLORS['text']}; font-size: 13px;")
        layout.addWidget(self._keepass_pw_label)

        self._keepass_pw_input = QLineEdit()
        self._keepass_pw_input.setPlaceholderText("KeePass password")
        self._keepass_pw_input.setEchoMode(QLineEdit.Password)
        self._keepass_pw_input.setVisible(False)
        layout.addWidget(self._keepass_pw_input)

        # Tier assignment
        tier_row = QHBoxLayout()
        tier_label = QLabel("Default tier for imported entries:")
        tier_label.setStyleSheet(f"color: {COLORS['text']}; font-size: 13px;")
        tier_row.addWidget(tier_label)

        self._tier_combo = QComboBox()
        self._tier_combo.addItem("Tier 0 (Auto — AI reads freely)", 0)
        self._tier_combo.addItem("Tier 1 (Approval — AI needs consent)", 1)
        self._tier_combo.addItem("Tier 2 (Deny — AI cannot see)", 2)
        self._tier_combo.setCurrentIndex(1)  # Default tier 1
        tier_row.addWidget(self._tier_combo)
        layout.addLayout(tier_row)

        # Conflict handling
        conflict_row = QHBoxLayout()
        conflict_label = QLabel("On conflict (duplicate name):")
        conflict_label.setStyleSheet(f"color: {COLORS['text']}; font-size: 13px;")
        conflict_row.addWidget(conflict_label)

        self._conflict_combo = QComboBox()
        self._conflict_combo.addItem("Skip existing", "skip")
        self._conflict_combo.addItem("Overwrite existing", "overwrite")
        self._conflict_combo.addItem("Create duplicate", "duplicate")
        conflict_row.addWidget(self._conflict_combo)
        layout.addLayout(conflict_row)

        layout.addStretch()
        self._stack.addWidget(page)

    # ---- Page 2: Preview ----

    def _setup_page_preview(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)

        self._preview_label = QLabel("Preview: 0 entries to import")
        self._preview_label.setStyleSheet(
            f"color: {COLORS['text']}; font-size: 14px; font-weight: 600;"
        )
        layout.addWidget(self._preview_label)

        self._preview_table = QTableWidget()
        self._preview_table.setColumnCount(4)
        self._preview_table.setHorizontalHeaderLabels(
            ["Folder", "Name", "Fields", "Tier"]
        )
        self._preview_table.setSelectionBehavior(QTableWidget.SelectRows)
        self._preview_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self._preview_table.setAlternatingRowColors(True)
        self._preview_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self._preview_table.setStyleSheet(f"""
            QTableWidget {{
                background: {COLORS['bg']};
                gridline-color: {COLORS['border']};
                border: 1px solid {COLORS['border']};
                border-radius: 6px;
            }}
            QTableWidget::item {{
                padding: 4px 8px;
            }}
            QTableWidget::item:selected {{
                background: {COLORS['bg_selected']};
                color: white;
            }}
            QHeaderView::section {{
                background: {COLORS['bg_panel']};
                color: {COLORS['text_secondary']};
                font-weight: 600;
                font-size: 12px;
                padding: 8px;
                border: none;
                border-bottom: 1px solid {COLORS['border']};
            }}
        """)
        layout.addWidget(self._preview_table, 1)

        self._stack.addWidget(page)

    # ---- Page 3: Progress / Results ----

    def _setup_page_progress(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        self._progress_title = QLabel("Importing entries...")
        self._progress_title.setStyleSheet(
            f"color: {COLORS['text']}; font-size: 16px; font-weight: 600;"
        )
        self._progress_title.setAlignment(Qt.AlignCenter)
        layout.addWidget(self._progress_title)

        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 0)  # Indeterminate
        self._progress_bar.setFixedWidth(400)
        layout.addWidget(self._progress_bar, alignment=Qt.AlignCenter)

        # As long as it has to be, and the names in it are text, never markup.
        self._progress_status = QPlainTextEdit()
        self._progress_status.setReadOnly(True)
        layout.addWidget(self._progress_status, 1)

        self._stack.addWidget(page)

    # ---- Navigation ----

    def _go_next(self):
        current = self._stack.currentIndex()

        if current == 0:
            # Validate format page
            if not self._file_path:
                QMessageBox.warning(self, "No File", "Please select a file to import.")
                return

            fmt_id = self._format_combo.currentData()
            if fmt_id == "keepass" and not self._keepass_pw_input.text():
                QMessageBox.warning(self, "Password Required", "Enter the KeePass master password.")
                return

            # Parse preview
            if not self._load_preview():
                return

            self._stack.setCurrentIndex(1)
            self._back_btn.setVisible(True)
            self._title_label.setText("Import Preview")

        elif current == 1:
            # Start import
            self._start_import()
            self._stack.setCurrentIndex(2)
            self._back_btn.setVisible(False)
            self._next_btn.setVisible(False)
            self._cancel_btn.setVisible(False)
            self._title_label.setText("Importing...")

    def _go_back(self):
        current = self._stack.currentIndex()
        if current > 0:
            self._stack.setCurrentIndex(current - 1)
            self._back_btn.setVisible(current - 1 > 0)
            self._title_label.setText("Import Entries")

    # ---- Format change ----

    @Slot(int)
    def _on_format_changed(self, index):
        fmt_id = self._format_combo.currentData()
        if fmt_id and fmt_id in FORMATS:
            self._format_desc.setText(FORMATS[fmt_id]["description"])

        # Show/hide KeePass password field
        is_keepass = fmt_id == "keepass"
        self._keepass_pw_label.setVisible(is_keepass)
        self._keepass_pw_input.setVisible(is_keepass)

        # Clear file selection when format changes
        self._file_path = None
        self._file_input.clear()

    # ---- File picker ----

    def _browse_file(self):
        fmt_id = self._format_combo.currentData()
        extensions = FORMATS.get(fmt_id, {}).get("extensions", "All Files (*)")

        file_path, _ = QFileDialog.getOpenFileName(
            self, "Select Import File", "", extensions
        )
        if file_path:
            self._file_path = file_path
            self._file_input.setText(file_path)

    # ---- Preview ----

    def _load_preview(self) -> bool:
        """Read the selected file and list its entries. False: there is nothing to import, and the person knows."""
        fmt_id = self._format_combo.currentData()
        password = [self._keepass_pw_input.text()] if fmt_id == "keepass" else []
        try:
            self._items = read_items(fmt_id, self._file_path, *password)
        except ImportStopped as e:
            QMessageBox.warning(self, "Parse Error", str(e))
            return False
        if not self._items:
            QMessageBox.warning(self, "No Entries", "No entries found in the selected file.")
            return False

        default_tier = self._tier_combo.currentData()
        self._preview_table.setRowCount(len(self._items))
        for row, item in enumerate(self._items):
            tier = default_tier if item["tier"] is None else item["tier"]
            keys = ", ".join(field["key"] for field in item["fields"]) or "name only"
            for column, text in enumerate(("/".join(item["folder"]), item["name"], keys, f"Tier {tier}")):
                self._preview_table.setItem(row, column, QTableWidgetItem(text))
        self._preview_label.setText(f"Preview: {len(self._items)} entries to import")
        return True

    # ---- Import execution ----

    def _start_import(self):
        """Kick off the background import."""
        self._worker = _ImportWorker(
            self._vault, self._items, self._tier_combo.currentData(), self._conflict_combo.currentData())
        self._worker.finished.connect(self._on_import_finished)
        self._worker.start()
        track_worker(self._worker)

    @Slot(object, str)
    def _on_import_finished(self, report, stopped: str):
        """Say what went in and what did not. Only an import that left nothing out is called complete."""
        self._worker = None
        complete = report is not None and not report.left_out
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(100)
        for title in (self._title_label, self._progress_title):
            title.setText("Import Complete" if complete else "Not Everything Was Imported")
        self._progress_status.setPlainText(stopped or str(report))
        self._progress_status.setStyleSheet(
            f"color: {COLORS['success' if complete else 'error']}; font-size: 13px;")
        self._cancel_btn.setVisible(True)
        self._cancel_btn.setText("Done" if complete else "Close")

    def reject(self):
        """Not while the import runs: it would go on, and nobody would see what it leaves out."""
        if self._worker is None:
            super().reject()
