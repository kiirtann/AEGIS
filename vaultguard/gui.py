"""AEGIS — Guardian of your Digital Identity (PySide6 Desktop GUI for Linux)."""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtGui import QCloseEvent, QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from .clipboard import copy_secret_to_clipboard
from .crypto import (
    PasswordPolicy,
    estimate_entropy_bits,
    generate_strong_password,
    random_asterisk_mask,
)
from .models import CredentialEntry, MaskedEntryView, ServiceMetadata
from .session import RateLimitError, SessionLockedError, VaultSession
from .storage import AuthenticationError, VaultError, VaultStorage

APP_NAME = "AEGIS"
APP_TAGLINE = "Guardian of your Digital Identity"

LABEL_PRESETS = ["Personal", "Work", "Finance", "Social", "Custom"]

KNOWN_DOMAINS: dict[str, str] = {
    "gmail": "mail.google.com",
    "google": "google.com",
    "youtube": "youtube.com",
    "github": "github.com",
    "gitlab": "gitlab.com",
    "proton": "proton.me",
    "protonmail": "proton.me",
    "outlook": "outlook.live.com",
    "hotmail": "outlook.live.com",
    "twitter": "x.com",
    "x": "x.com",
    "reddit": "reddit.com",
    "discord": "discord.com",
    "slack": "slack.com",
    "netflix": "netflix.com",
    "spotify": "spotify.com",
    "amazon": "amazon.com",
    "aws": "aws.amazon.com",
    "linkedin": "linkedin.com",
    "instagram": "instagram.com",
    "facebook": "facebook.com",
    "steam": "store.steampowered.com",
    "paypal": "paypal.com",
    "stripe": "stripe.com",
    "cloudflare": "cloudflare.com",
    "notion": "notion.so",
    "figma": "figma.com",
    "openai": "chatgpt.com",
    "chatgpt": "chatgpt.com",
}

AVATAR_PALETTE = [
    "#3b82f6",  # sapphire
    "#10b981",  # emerald
    "#8b5cf6",  # violet
    "#f59e0b",  # amber
    "#ec4899",  # rose
    "#06b6d4",  # cyan
    "#6366f1",  # indigo
    "#14b8a6",  # teal
]

AEGIS_STYLESHEET = """
QMainWindow, QDialog {
    background-color: #0d1117;
    color: #e6edf3;
    font-family: "Inter", "Cantarell", "DejaVu Sans", sans-serif;
    font-size: 13.5px;
}

/* Header bar */
QFrame#headerBar {
    background-color: #11161f;
    border-bottom: 1px solid #1f2735;
}
QLabel#brandTitle {
    color: #f0f6fc;
    font-size: 18px;
    font-weight: 800;
    letter-spacing: 1.5px;
}
QLabel#brandTagline {
    color: #9da7b3;
    font-size: 13px;
}

/* Search input */
QLineEdit#searchBox {
    background-color: #161c26;
    color: #e6edf3;
    border: 1px solid #263042;
    border-radius: 16px;
    padding: 7px 14px;
    font-size: 13.5px;
}
QLineEdit#searchBox:focus {
    border: 1px solid #3b82f6;
    background-color: #1a2130;
}

/* Standard inputs */
QLineEdit, QSpinBox {
    background-color: #161c26;
    color: #e6edf3;
    border: 1px solid #263042;
    border-radius: 7px;
    padding: 7px 10px;
    font-size: 13px;
}
QLineEdit:focus, QSpinBox:focus {
    border: 1px solid #3b82f6;
}

/* Tick-circle radio buttons */
QRadioButton {
    spacing: 7px;
    color: #c9d1d9;
    padding: 5px 8px;
    border-radius: 7px;
    font-size: 13px;
}
QRadioButton:hover {
    color: #ffffff;
    background-color: #18202c;
}
QRadioButton::indicator {
    width: 15px;
    height: 15px;
    border-radius: 8px;
    border: 2px solid #48556a;
    background-color: #0d1117;
}
QRadioButton::indicator:hover {
    border-color: #60a5fa;
}
QRadioButton::indicator:checked {
    border: 2px solid #3b82f6;
    background-color: #3b82f6;
}

/* Checkboxes */
QCheckBox {
    spacing: 8px;
    color: #d0d7de;
    font-size: 13px;
}

/* Left navigation sidebar */
QFrame#navRail {
    background-color: #0f141c;
    border-right: 1px solid #1f2735;
}
QLabel#railSectionLabel {
    color: #9da7b3;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.9px;
}
QFrame[navRow="true"] {
    background-color: transparent;
    border-radius: 9px;
}
QFrame[navRow="true"]:hover {
    background-color: #17202e;
}
QFrame[navRow="true"][active="true"] {
    background-color: #1c2b45;
}
QLabel#navCountPill {
    background-color: #1a2230;
    color: #adbac7;
    border-radius: 10px;
    padding: 2px 10px;
    font-size: 12.5px;
    font-weight: 700;
}
QLabel#navCountPillActive {
    background-color: #2563eb;
    color: #ffffff;
    border-radius: 10px;
    padding: 2px 10px;
    font-size: 12.5px;
    font-weight: 700;
}
QFrame#storageCard {
    background-color: #141a24;
    border: 1px solid #1f2938;
    border-radius: 10px;
}

/* Modern [ - ] value [ + ] stepper control */
QFrame#stepperBox {
    background-color: #10151e;
    border: 1px solid #263143;
    border-radius: 8px;
}
QPushButton#stepperBtn {
    background-color: #1a2230;
    color: #e6edf3;
    border: none;
    border-radius: 6px;
    padding: 0px;
    font-size: 16px;
    font-weight: 700;
}
QPushButton#stepperBtn:hover {
    background-color: #2563eb;
    color: #ffffff;
}
QPushButton#stepperBtn:pressed {
    background-color: #1d4ed8;
}
QLabel#stepperValue {
    color: #f0f6fc;
    font-size: 13.5px;
    font-weight: 700;
    padding: 0px 6px;
}

/* Collapse / expand buttons */
QPushButton#collapseBtn {
    background-color: #161d29;
    color: #9da7b3;
    border: 1px solid #263143;
    border-radius: 7px;
    padding: 0px;
    font-size: 13px;
    font-weight: 700;
}
QPushButton#collapseBtn:hover {
    background-color: #1f2a3d;
    color: #ffffff;
    border-color: #3b82f6;
}

/* Middle service list */
QFrame#listPane {
    background-color: #11161f;
    border-right: 1px solid #1f2735;
}
QListWidget#serviceList {
    background-color: transparent;
    border: none;
    outline: none;
    padding: 6px;
    font-size: 13.5px;
}
QListWidget#serviceList::item {
    border-radius: 9px;
    padding: 9px 10px;
    margin-bottom: 3px;
    color: #e6edf3;
}
QListWidget#serviceList::item:hover {
    background-color: #18202c;
}
QListWidget#serviceList::item:selected {
    background-color: #1e2d45;
    color: #ffffff;
}

/* Right detail pane */
QFrame#detailPane {
    background-color: #0d1117;
}
QScrollArea {
    background-color: transparent;
    border: none;
}
QWidget#detailContainer {
    background-color: transparent;
}
QFrame#credCard {
    background-color: #151b26;
    border: 1px solid #242e3f;
    border-radius: 12px;
}
QFrame#serviceBanner {
    background-color: #141b27;
    border: 1px solid #253247;
    border-radius: 10px;
}
QFrame#fieldRow {
    background-color: #10151e;
    border: 1px solid #1f2837;
    border-radius: 8px;
}
QFrame#settingsGroup {
    background-color: #141a24;
    border: 1px solid #232d3f;
    border-radius: 11px;
}
QFrame#settingDivider {
    background-color: #1f2837;
    max-height: 1px;
    min-height: 1px;
}
QLabel#sectionHeading {
    color: #60a5fa;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.7px;
}
QLabel#settingTitle {
    color: #f0f6fc;
    font-size: 14px;
    font-weight: 600;
}
QLabel#settingDesc {
    color: #9da7b3;
    font-size: 13px;
}
QLabel#fieldLabel {
    color: #9da7b3;
    font-size: 12.5px;
    font-weight: 700;
    letter-spacing: 0.5px;
}
QLabel#fieldValue {
    color: #f0f6fc;
    font-size: 14.5px;
}
QLabel#passwordValue {
    color: #e6edf3;
    font-family: "JetBrains Mono", "Fira Code", "DejaVu Sans Mono", monospace;
    font-size: 14.5px;
}
QLabel#domainPill {
    background-color: #182233;
    color: #79c0ff;
    border: 1px solid #263954;
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 12.5px;
}
QLabel#vaultPill {
    background-color: #161b22;
    color: #9da7b3;
    border: 1px solid #263042;
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 12.5px;
}

/* Buttons */
QPushButton {
    background-color: #2563eb;
    color: #ffffff;
    border: none;
    border-radius: 8px;
    padding: 7px 14px;
    font-size: 13px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #3b82f6;
}
QPushButton#secondary {
    background-color: #1b2230;
    color: #d0d7de;
    border: 1px solid #2b3547;
    padding: 6px 12px;
}
QPushButton#secondary:hover {
    background-color: #242e40;
    color: #ffffff;
}
QPushButton#menuBtn {
    background-color: #1b2230;
    color: #e6edf3;
    border: 1px solid #2b3547;
    border-radius: 8px;
    padding: 6px 11px;
    font-size: 16px;
    font-weight: 700;
}
QPushButton#menuBtn:hover {
    background-color: #242e40;
    border-color: #3b82f6;
}
QPushButton#menuBtn::menu-indicator {
    image: none;
    width: 0px;
}
QPushButton#ghostBtn {
    background-color: transparent;
    color: #9da7b3;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 12.5px;
    font-weight: 600;
}
QPushButton#ghostBtn:hover {
    background-color: #1f293a;
    color: #e6edf3;
}
QPushButton#dangerGhost {
    background-color: transparent;
    color: #f87171;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 12.5px;
    font-weight: 600;
}
QPushButton#dangerGhost:hover {
    background-color: #3b191e;
    color: #fca5a5;
}

/* Status pills */
QPushButton#statusLocked {
    background-color: #2d161b;
    color: #f87171;
    border: 1px solid #7f1d1d;
    border-radius: 14px;
    padding: 5px 13px;
    font-size: 12.5px;
    font-weight: 700;
}
QPushButton#statusLocked:hover {
    background-color: #3d1d24;
}
QPushButton#statusUnlocked {
    background-color: #122b1e;
    color: #4ade80;
    border: 1px solid #166534;
    border-radius: 14px;
    padding: 5px 13px;
    font-size: 12.5px;
    font-weight: 700;
}
QPushButton#statusUnlocked:hover {
    background-color: #173826;
}

/* Dropdown menu */
QMenu {
    background-color: #161c26;
    color: #e6edf3;
    border: 1px solid #2b3547;
    border-radius: 10px;
    padding: 6px;
    font-size: 13px;
}
QMenu::item {
    padding: 8px 18px;
    border-radius: 6px;
}
QMenu::item:selected {
    background-color: #1e3a5f;
    color: #ffffff;
}
QMenu::separator {
    height: 1px;
    background: #242e3f;
    margin: 5px 8px;
}

/* Footer status bar */
QFrame#footerBar {
    background-color: #0f141c;
    border-top: 1px solid #1f2735;
}
"""


def guess_domain_from_title(title: str) -> str:
    """Guess an editable web domain from a service title."""
    cleaned = title.strip().lower()
    if not cleaned:
        return ""
    # If the user already typed a domain-like string (e.g., "mybank.co.uk")
    if "." in cleaned and " " not in cleaned:
        return cleaned.removeprefix("https://").removeprefix("http://").removeprefix("www.").split("/")[0]
    compact = re.sub(r"[^a-z0-9]", "", cleaned)
    if compact in KNOWN_DOMAINS:
        return KNOWN_DOMAINS[compact]
    first_word = re.sub(r"[^a-z0-9]", "", cleaned.split()[0])
    if first_word in KNOWN_DOMAINS:
        return KNOWN_DOMAINS[first_word]
    if compact:
        return f"{compact}.com"
    return ""


def _avatar_color(name: str) -> str:
    digest = hashlib.sha256(name.strip().lower().encode("utf-8")).digest()
    return AVATAR_PALETTE[digest[0] % len(AVATAR_PALETTE)]


def _make_monogram_icon(name: str, size: int = 34) -> QIcon:
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QColor(_avatar_color(name)))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawRoundedRect(0, 0, size, size, size * 0.28, size * 0.28)
    painter.setPen(QColor("#ffffff"))
    font = QFont("Inter", max(10, int(size * 0.42)), QFont.Weight.Bold)
    painter.setFont(font)
    letter = (name.strip()[:1] or "?").upper()
    painter.drawText(pix.rect(), Qt.AlignmentFlag.AlignCenter, letter)
    painter.end()
    return QIcon(pix)


def _make_monogram_label(name: str, size: int = 44) -> QLabel:
    lbl = QLabel()
    lbl.setFixedSize(size, size)
    lbl.setPixmap(_make_monogram_icon(name, size).pixmap(size, size))
    return lbl


class SidebarNavItem(QFrame):
    """Clickable sidebar navigation row with label and right-aligned count pill."""

    def __init__(self, label: str, on_click, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._on_click = on_click
        self.setProperty("navRow", True)
        self.setProperty("active", False)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        row = QHBoxLayout(self)
        row.setContentsMargins(12, 8, 10, 8)
        row.setSpacing(8)

        self.title_lbl = QLabel(label)
        self.title_lbl.setStyleSheet("color: #c9d1d9; font-weight: 600;")
        row.addWidget(self.title_lbl, 1)

        self.count_lbl = QLabel("0")
        self.count_lbl.setObjectName("navCountPill")
        row.addWidget(self.count_lbl)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._on_click()
        super().mousePressEvent(event)

    def set_count(self, count: int) -> None:
        self.count_lbl.setText(str(count))

    def set_active(self, active: bool) -> None:
        self.setProperty("active", active)
        self.title_lbl.setStyleSheet(
            "color: #60a5fa; font-size: 14px; font-weight: 700;"
            if active
            else "color: #d0d7de; font-size: 14px; font-weight: 600;"
        )
        self.count_lbl.setObjectName("navCountPillActive" if active else "navCountPill")
        for w in (self, self.count_lbl):
            w.style().unpolish(w)
            w.style().polish(w)


class StepperControl(QFrame):
    """Modern [ - ] value [ + ] numeric stepper with press-and-hold repeat."""

    def __init__(
        self,
        minimum: int,
        maximum: int,
        value: int,
        *,
        step: int = 1,
        suffix: str = "",
        value_width: int = 74,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("stepperBox")
        self._min = minimum
        self._max = maximum
        self._step = step
        self._suffix = suffix
        self._value = max(minimum, min(maximum, value))

        row = QHBoxLayout(self)
        row.setContentsMargins(4, 4, 4, 4)
        row.setSpacing(4)

        self.btn_dec = QPushButton("−")
        self.btn_dec.setObjectName("stepperBtn")
        self.btn_dec.setFixedSize(28, 28)
        self.btn_dec.setAutoRepeat(True)
        self.btn_dec.setAutoRepeatDelay(300)
        self.btn_dec.setAutoRepeatInterval(70)
        self.btn_dec.clicked.connect(self._decrement)

        self.val_lbl = QLabel()
        self.val_lbl.setObjectName("stepperValue")
        self.val_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.val_lbl.setMinimumWidth(value_width)

        self.btn_inc = QPushButton("+")
        self.btn_inc.setObjectName("stepperBtn")
        self.btn_inc.setFixedSize(28, 28)
        self.btn_inc.setAutoRepeat(True)
        self.btn_inc.setAutoRepeatDelay(300)
        self.btn_inc.setAutoRepeatInterval(70)
        self.btn_inc.clicked.connect(self._increment)

        row.addWidget(self.btn_dec)
        row.addWidget(self.val_lbl)
        row.addWidget(self.btn_inc)
        self._refresh()

    def _decrement(self) -> None:
        self._value = max(self._min, self._value - self._step)
        self._refresh()

    def _increment(self) -> None:
        self._value = min(self._max, self._value + self._step)
        self._refresh()

    def _refresh(self) -> None:
        self.val_lbl.setText(f"{self._value}{self._suffix}")

    def value(self) -> int:
        return self._value


class MasterPasswordDialog(QDialog):
    """Prompt for master password (unlock, first-time setup, or backup decrypt)."""

    def __init__(
        self,
        parent: Optional[QWidget] = None,
        *,
        setup_mode: bool = False,
        title: Optional[str] = None,
        prompt_text: Optional[str] = None,
    ) -> None:
        super().__init__(parent)
        self.setup_mode = setup_mode
        self.setWindowTitle(
            title or (f"{APP_NAME} — Create Master Password" if setup_mode else f"Unlock {APP_NAME}")
        )
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        default_msg = (
            f"Welcome to {APP_NAME} — {APP_TAGLINE}.\n\n"
            "Create a strong Master Password to encrypt your isolated vaults.\n"
            "Minimum 8 characters — it cannot be recovered if forgotten."
            if setup_mode
            else f"Enter your Master Password to unlock {APP_NAME}:"
        )
        intro = QLabel(prompt_text or default_msg)
        intro.setWordWrap(True)
        layout.addWidget(intro)

        form = QFormLayout()
        self.pw_input = QLineEdit()
        self.pw_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw_input.setPlaceholderText("Master password")
        form.addRow("Master Password:", self.pw_input)

        self.confirm_input: Optional[QLineEdit] = None
        if setup_mode:
            self.confirm_input = QLineEdit()
            self.confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
            self.confirm_input.setPlaceholderText("Re-enter master password")
            form.addRow("Confirm Password:", self.confirm_input)

        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        pw = self.pw_input.text()
        if self.setup_mode:
            if len(pw) < 8:
                QMessageBox.warning(self, "Too Short", "Master password must be at least 8 characters.")
                return
            if self.confirm_input and pw != self.confirm_input.text():
                QMessageBox.warning(self, "Mismatch", "Master passwords do not match.")
                return
        elif not pw:
            QMessageBox.warning(self, "Required", "Please enter your master password.")
            return
        self.accept()

    def password(self) -> str:
        return self.pw_input.text()


class ChangeMasterDialog(QDialog):
    """Dialog to rotate the master password across all isolated vaults."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"{APP_NAME} — Change Master Password")
        self.setMinimumWidth(430)

        layout = QVBoxLayout(self)
        info = QLabel(
            "Changing your master password atomically re-encrypts every isolated service vault "
            "with fresh salts and nonces."
        )
        info.setWordWrap(True)
        layout.addWidget(info)

        form = QFormLayout()
        self.old_input = QLineEdit()
        self.old_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_input = QLineEdit()
        self.new_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_input = QLineEdit()
        self.confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Current Master Password:", self.old_input)
        form.addRow("New Master Password:", self.new_input)
        form.addRow("Confirm New Password:", self.confirm_input)
        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        if not self.old_input.text():
            QMessageBox.warning(self, "Required", "Enter your current master password.")
            return
        if len(self.new_input.text()) < 8:
            QMessageBox.warning(self, "Too Short", "New master password must be at least 8 characters.")
            return
        if self.new_input.text() != self.confirm_input.text():
            QMessageBox.warning(self, "Mismatch", "New master passwords do not match.")
            return
        self.accept()

    def values(self) -> tuple[str, str]:
        return self.old_input.text(), self.new_input.text()


class SettingsDialog(QDialog):
    """Clean, well-aligned Security & Customization settings for AEGIS."""

    def __init__(self, session: VaultSession, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.session = session
        cfg = session.config
        self.setWindowTitle(f"{APP_NAME} — Security Settings")
        self.setMinimumSize(600, 620)
        self.setSizeGripEnabled(True)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(20, 18, 20, 16)
        outer.setSpacing(14)

        hdr = QLabel("Security & Preferences")
        hdr.setStyleSheet("font-size: 18px; font-weight: 700; color: #f0f6fc;")
        outer.addWidget(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, 6, 0)
        layout.setSpacing(14)

        # Group 1: Session & Lockout
        self.timeout_spin = StepperControl(10, 3600, cfg.auto_lock_seconds, step=10, suffix=" sec")
        self.attempts_spin = StepperControl(2, 10, cfg.max_failed_attempts, step=1, suffix=" tries")

        layout.addWidget(
            self._build_section(
                "SESSION & LOCKOUT",
                [
                    (
                        "Idle Auto-Lock Timeout",
                        "Automatically lock AEGIS and wipe memory after inactivity.",
                        self.timeout_spin,
                    ),
                    (
                        "Failed Attempts Before Lockout",
                        "Trigger exponential cooldown after consecutive wrong passwords.",
                        self.attempts_spin,
                    ),
                ],
            )
        )

        # Group 2: Clipboard & Masking
        self.clip_spin = StepperControl(5, 300, cfg.clipboard_clear_seconds, step=5, suffix=" sec")

        self.chk_clear_on_lock = QCheckBox("Enabled")
        self.chk_clear_on_lock.setChecked(cfg.clear_clipboard_on_lock)

        mask_widget = QWidget()
        mask_row = QHBoxLayout(mask_widget)
        mask_row.setContentsMargins(0, 0, 0, 0)
        mask_row.setSpacing(8)
        self.mask_min_spin = StepperControl(4, 24, cfg.mask_min_asterisks, step=1, value_width=36)
        dash = QLabel("to")
        dash.setStyleSheet("color: #9da7b3; font-size: 13px;")
        self.mask_max_spin = StepperControl(6, 32, cfg.mask_max_asterisks, step=1, value_width=36)
        mask_row.addWidget(self.mask_min_spin)
        mask_row.addWidget(dash)
        mask_row.addWidget(self.mask_max_spin)

        layout.addWidget(
            self._build_section(
                "CLIPBOARD & LOCKED MASKING",
                [
                    (
                        "Clipboard Auto-Clear Delay",
                        "Clear copied passwords from the Linux clipboard automatically.",
                        self.clip_spin,
                    ),
                    (
                        "Clear Clipboard on Lock / Exit",
                        "Immediately erase copied passwords when locking or closing AEGIS.",
                        self.chk_clear_on_lock,
                    ),
                    (
                        "Random Asterisk Mask Range",
                        "Number of * shown when locked so true password length stays hidden.",
                        mask_widget,
                    ),
                ],
            )
        )

        # Group 3: Password Generator Defaults
        self.pwlen_spin = StepperControl(12, 64, cfg.default_password_length, step=1, suffix=" chars")

        chars_widget = QWidget()
        chars_row = QHBoxLayout(chars_widget)
        chars_row.setContentsMargins(0, 0, 0, 0)
        chars_row.setSpacing(12)
        self.chk_upper = QCheckBox("A-Z")
        self.chk_upper.setChecked(cfg.gen_use_upper)
        self.chk_lower = QCheckBox("a-z")
        self.chk_lower.setChecked(cfg.gen_use_lower)
        self.chk_digits = QCheckBox("0-9")
        self.chk_digits.setChecked(cfg.gen_use_digits)
        self.chk_symbols = QCheckBox("!@#$")
        self.chk_symbols.setChecked(cfg.gen_use_symbols)
        for cb in (self.chk_upper, self.chk_lower, self.chk_digits, self.chk_symbols):
            chars_row.addWidget(cb)

        self.chk_ambig = QCheckBox("Exclude (I, l, 1, O, 0)")
        self.chk_ambig.setChecked(cfg.gen_exclude_ambiguous)

        layout.addWidget(
            self._build_section(
                "PASSWORD GENERATOR DEFAULTS",
                [
                    (
                        "Default Password Length",
                        "Length used when clicking Generate in dialogs or the generator.",
                        self.pwlen_spin,
                    ),
                    (
                        "Included Character Sets",
                        "Character classes guaranteed in generated passwords.",
                        chars_widget,
                    ),
                    (
                        "Ambiguous Characters",
                        "Avoid visually similar characters for easier manual reading.",
                        self.chk_ambig,
                    ),
                ],
            )
        )

        layout.addStretch()
        scroll.setWidget(content)
        outer.addWidget(scroll, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        btn_cancel = QPushButton("Cancel")
        btn_cancel.setObjectName("secondary")
        btn_cancel.clicked.connect(self.reject)
        btn_save = QPushButton("Save Settings")
        btn_save.clicked.connect(self._on_save)
        btn_row.addWidget(btn_cancel)
        btn_row.addWidget(btn_save)
        outer.addLayout(btn_row)

    @staticmethod
    def _build_section(title: str, rows: list[tuple[str, str, QWidget]]) -> QFrame:
        card = QFrame()
        card.setObjectName("settingsGroup")
        v = QVBoxLayout(card)
        v.setContentsMargins(18, 14, 18, 14)
        v.setSpacing(12)

        sec_lbl = QLabel(title)
        sec_lbl.setObjectName("sectionHeading")
        v.addWidget(sec_lbl)

        for idx, (row_title, row_desc, control) in enumerate(rows):
            if idx > 0:
                div = QFrame()
                div.setObjectName("settingDivider")
                v.addWidget(div)
            row = QHBoxLayout()
            row.setSpacing(16)
            text_col = QVBoxLayout()
            text_col.setSpacing(2)
            t_lbl = QLabel(row_title)
            t_lbl.setObjectName("settingTitle")
            d_lbl = QLabel(row_desc)
            d_lbl.setObjectName("settingDesc")
            d_lbl.setWordWrap(True)
            text_col.addWidget(t_lbl)
            text_col.addWidget(d_lbl)
            row.addLayout(text_col, 1)
            row.addWidget(control, alignment=Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            v.addLayout(row)

        return card

    def _on_save(self) -> None:
        if not any(
            (
                self.chk_upper.isChecked(),
                self.chk_lower.isChecked(),
                self.chk_digits.isChecked(),
                self.chk_symbols.isChecked(),
            )
        ):
            QMessageBox.warning(self, "Invalid Policy", "Select at least one character set.")
            return
        mask_min = self.mask_min_spin.value()
        mask_max = max(mask_min, self.mask_max_spin.value())

        cfg = self.session.config
        cfg.clipboard_clear_seconds = self.clip_spin.value()
        cfg.clear_clipboard_on_lock = self.chk_clear_on_lock.isChecked()
        cfg.default_password_length = self.pwlen_spin.value()
        cfg.gen_use_upper = self.chk_upper.isChecked()
        cfg.gen_use_lower = self.chk_lower.isChecked()
        cfg.gen_use_digits = self.chk_digits.isChecked()
        cfg.gen_use_symbols = self.chk_symbols.isChecked()
        cfg.gen_exclude_ambiguous = self.chk_ambig.isChecked()
        cfg.mask_min_asterisks = mask_min
        cfg.mask_max_asterisks = mask_max
        cfg.max_failed_attempts = self.attempts_spin.value()
        self.session.set_timeout(self.timeout_spin.value())
        self.accept()


class PasswordGeneratorDialog(QDialog):
    """Interactive strong password generator."""

    def __init__(self, session: VaultSession, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        cfg = session.config
        self.clip_seconds = cfg.clipboard_clear_seconds
        self.setWindowTitle(f"{APP_NAME} — Password Generator")
        self.setMinimumWidth(520)
        self.setSizeGripEnabled(True)

        layout = QVBoxLayout(self)
        self.output = QLineEdit()
        self.output.setFont(QFont("Monospace", 12))
        self.output.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        layout.addWidget(self.output)

        self.entropy_label = QLabel("")
        self.entropy_label.setStyleSheet("color: #4ade80; font-weight: 600;")
        layout.addWidget(self.entropy_label)

        form = QFormLayout()
        self.len_spin = QSpinBox()
        self.len_spin.setRange(12, 64)
        self.len_spin.setValue(cfg.default_password_length)
        form.addRow("Length:", self.len_spin)

        self.chk_upper = QCheckBox("Uppercase (A-Z)")
        self.chk_upper.setChecked(cfg.gen_use_upper)
        self.chk_lower = QCheckBox("Lowercase (a-z)")
        self.chk_lower.setChecked(cfg.gen_use_lower)
        self.chk_digits = QCheckBox("Digits (0-9)")
        self.chk_digits.setChecked(cfg.gen_use_digits)
        self.chk_symbols = QCheckBox("Symbols (!@#$...)")
        self.chk_symbols.setChecked(cfg.gen_use_symbols)
        self.chk_ambig = QCheckBox("Exclude ambiguous characters (I, l, 1, O, 0)")
        self.chk_ambig.setChecked(cfg.gen_exclude_ambiguous)

        for w in (self.chk_upper, self.chk_lower, self.chk_digits, self.chk_symbols, self.chk_ambig):
            form.addRow(w)
            w.stateChanged.connect(self.regenerate)
        self.len_spin.valueChanged.connect(self.regenerate)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        btn_regen = QPushButton("Regenerate")
        btn_regen.setObjectName("secondary")
        btn_regen.clicked.connect(self.regenerate)
        btn_copy = QPushButton(f"Copy ({self.clip_seconds}s auto-clear)")
        btn_copy.clicked.connect(self._copy)
        btn_close = QPushButton("Close")
        btn_close.setObjectName("secondary")
        btn_close.clicked.connect(self.accept)
        btn_row.addWidget(btn_regen)
        btn_row.addWidget(btn_copy)
        btn_row.addWidget(btn_close)
        layout.addLayout(btn_row)

        self.regenerate()

    def regenerate(self) -> None:
        try:
            policy = PasswordPolicy(
                length=self.len_spin.value(),
                use_upper=self.chk_upper.isChecked(),
                use_lower=self.chk_lower.isChecked(),
                use_digits=self.chk_digits.isChecked(),
                use_symbols=self.chk_symbols.isChecked(),
                exclude_ambiguous=self.chk_ambig.isChecked(),
            )
            pw = generate_strong_password(policy)
            self.output.setText(pw)
            bits = estimate_entropy_bits(pw)
            self.entropy_label.setText(f"Length: {len(pw)} chars  ·  Estimated strength: {bits} bits")
        except ValueError as exc:
            self.entropy_label.setText(str(exc))

    def _copy(self) -> None:
        pw = self.output.text()
        if pw and copy_secret_to_clipboard(pw, clear_after_seconds=self.clip_seconds):
            self.entropy_label.setText(f"Copied to clipboard! Auto-clears in {self.clip_seconds}s.")


class CredentialDialog(QDialog):
    """Flexible dialog supporting 3 distinct modes: 'new', 'add_account', and 'edit'."""

    def __init__(
        self,
        session: VaultSession,
        parent: Optional[QWidget] = None,
        *,
        mode: str = "new",  # "new" | "add_account" | "edit"
        target_service: Optional[ServiceMetadata] = None,
        edit_entry: Optional[CredentialEntry] = None,
    ) -> None:
        super().__init__(parent)
        self.session = session
        self.mode = mode
        self.target_service = target_service
        self._domain_manually_edited = mode != "new"
        self._updating_domain_auto = False

        titles = {
            "new": f"{APP_NAME} — New Service / Credential",
            "add_account": f"{APP_NAME} — Add Account to {target_service.name if target_service else ''}",
            "edit": f"{APP_NAME} — Edit Credential",
        }
        self.setWindowTitle(titles.get(mode, APP_NAME))
        self.setMinimumWidth(560)
        self.setSizeGripEnabled(True)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        # Locked service context banner for 'add_account' and 'edit'
        if mode in ("add_account", "edit") and target_service is not None:
            banner = QFrame()
            banner.setObjectName("serviceBanner")
            b_lay = QHBoxLayout(banner)
            b_lay.setContentsMargins(12, 10, 12, 10)
            b_lay.setSpacing(12)
            b_lay.addWidget(_make_monogram_label(target_service.name, 38))
            b_col = QVBoxLayout()
            b_col.setSpacing(2)
            sub_txt = (
                "Adding new account under this service group"
                if mode == "add_account"
                else "Editing credential in this isolated vault"
            )
            b_title = QLabel(target_service.name)
            b_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #f0f6fc;")
            b_sub = QLabel(sub_txt)
            b_sub.setStyleSheet("font-size: 13px; color: #9da7b3;")
            b_col.addWidget(b_title)
            b_col.addWidget(b_sub)
            b_lay.addLayout(b_col, 1)
            layout.addWidget(banner)

        form = QFormLayout()
        form.setSpacing(10)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)

        # Service / Category / Domain fields (only shown where appropriate)
        self.service_input: Optional[QLineEdit] = None
        self.cat_web_radio: Optional[QRadioButton] = None
        self.cat_app_radio: Optional[QRadioButton] = None
        self.domain_input: Optional[QLineEdit] = None

        if mode == "new":
            self.service_input = QLineEdit()
            self.service_input.setPlaceholderText("e.g., GitHub, Gmail, Steam, SSH-Prod")
            self.service_input.textChanged.connect(self._on_title_changed)
            form.addRow("Service / App:", self.service_input)

            # Sequential tick-circle radios for Category
            cat_row = QHBoxLayout()
            cat_row.setSpacing(14)
            self.cat_group = QButtonGroup(self)
            self.cat_web_radio = QRadioButton("Website")
            self.cat_app_radio = QRadioButton("Application")
            self.cat_web_radio.setChecked(True)
            self.cat_group.addButton(self.cat_web_radio)
            self.cat_group.addButton(self.cat_app_radio)
            self.cat_web_radio.toggled.connect(self._on_category_toggled)
            cat_row.addWidget(self.cat_web_radio)
            cat_row.addWidget(self.cat_app_radio)
            cat_row.addStretch()
            form.addRow("Category:", cat_row)

            self.domain_input = QLineEdit()
            self.domain_input.setPlaceholderText("Auto-guessed from title (editable, comma-separated)")
            self.domain_input.textEdited.connect(self._on_domain_edited)
            form.addRow("Domain(s):", self.domain_input)
        elif mode == "edit" and target_service is not None:
            self.domain_input = QLineEdit(", ".join(target_service.domains))
            self.domain_input.setPlaceholderText("e.g., github.com (comma-separated)")
            form.addRow("Domain(s):", self.domain_input)

        # Username
        self.username_input = QLineEdit(edit_entry.username if edit_entry else "")
        self.username_input.setPlaceholderText("username or email")
        form.addRow("Username:", self.username_input)

        # Flexible password row
        pw_col = QVBoxLayout()
        pw_col.setSpacing(6)
        pw_row = QHBoxLayout()
        pw_row.setSpacing(6)
        self.password_input = QLineEdit(edit_entry.password if edit_entry else "")
        self.password_input.setFont(QFont("Monospace", 11))
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_input.setMinimumWidth(280)
        self.password_input.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.password_input.textChanged.connect(self._update_strength)

        self.btn_gen = QPushButton("Generate")
        self.btn_gen.setObjectName("secondary")
        self.btn_gen.clicked.connect(self._generate_pw)
        self.btn_toggle = QPushButton("Show")
        self.btn_toggle.setObjectName("secondary")
        self.btn_toggle.clicked.connect(self._toggle_pw)
        pw_row.addWidget(self.password_input, 1)
        pw_row.addWidget(self.btn_gen)
        pw_row.addWidget(self.btn_toggle)
        pw_col.addLayout(pw_row)

        self.strength_label = QLabel("")
        pw_col.addWidget(self.strength_label)
        form.addRow("Password:", pw_col)

        # Sequential tick-circle radios for Label
        label_col = QVBoxLayout()
        label_col.setSpacing(6)
        label_row = QHBoxLayout()
        label_row.setSpacing(8)
        self.label_group = QButtonGroup(self)
        self._label_radios: dict[str, QRadioButton] = {}
        for name in LABEL_PRESETS:
            rb = QRadioButton(name)
            self.label_group.addButton(rb)
            self._label_radios[name] = rb
            label_row.addWidget(rb)
        label_row.addStretch()
        label_col.addLayout(label_row)

        self.custom_label_input = QLineEdit()
        self.custom_label_input.setPlaceholderText("Enter custom label...")
        self.custom_label_input.setVisible(False)
        label_col.addWidget(self.custom_label_input)

        self._label_radios["Custom"].toggled.connect(
            lambda checked: self.custom_label_input.setVisible(checked)
        )

        # Select initial label radio
        existing_label = edit_entry.label.strip() if edit_entry else "Personal"
        if existing_label in self._label_radios and existing_label != "Custom":
            self._label_radios[existing_label].setChecked(True)
        elif existing_label:
            self._label_radios["Custom"].setChecked(True)
            self.custom_label_input.setText(existing_label)
            self.custom_label_input.setVisible(True)
        else:
            self._label_radios["Personal"].setChecked(True)

        form.addRow("Label:", label_col)

        # Notes
        self.notes_input = QLineEdit(edit_entry.notes if edit_entry else "")
        self.notes_input.setPlaceholderText("Optional encrypted notes")
        form.addRow("Notes:", self.notes_input)

        layout.addLayout(form)
        self._update_strength()

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_title_changed(self, text: str) -> None:
        if self._domain_manually_edited or self.domain_input is None:
            return
        if self.cat_web_radio and self.cat_web_radio.isChecked():
            self._updating_domain_auto = True
            self.domain_input.setText(guess_domain_from_title(text))
            self._updating_domain_auto = False

    def _on_category_toggled(self, is_web: bool) -> None:
        if self._domain_manually_edited or self.domain_input is None or self.service_input is None:
            return
        self._updating_domain_auto = True
        self.domain_input.setText(guess_domain_from_title(self.service_input.text()) if is_web else "")
        self._updating_domain_auto = False

    def _on_domain_edited(self, text: str) -> None:
        if not self._updating_domain_auto:
            self._domain_manually_edited = bool(text.strip())

    def _update_strength(self) -> None:
        pw = self.password_input.text()
        if not pw:
            self.strength_label.setText("Enter or generate a strong password")
            self.strength_label.setStyleSheet("color: #9da7b3; font-size: 13px;")
            return
        bits = estimate_entropy_bits(pw)
        if bits >= 90:
            tier, color = "Very Strong", "#4ade80"
        elif bits >= 65:
            tier, color = "Strong", "#60a5fa"
        elif bits >= 45:
            tier, color = "Moderate", "#fbbf24"
        else:
            tier, color = "Weak", "#f87171"
        self.strength_label.setText(f"{len(pw)} chars · {tier} ({bits} bits)")
        self.strength_label.setStyleSheet(f"color: {color}; font-size: 13px; font-weight: 600;")

    def _generate_pw(self) -> None:
        pw = generate_strong_password(self.session.config.password_policy())
        self.password_input.setText(pw)
        self.password_input.setEchoMode(QLineEdit.EchoMode.Normal)
        self.btn_toggle.setText("Hide")
        # Gently expand dialog width if a very long password was generated
        if len(pw) > 30 and self.width() < 660:
            self.resize(min(780, 460 + len(pw) * 6), self.height())

    def _toggle_pw(self) -> None:
        if self.password_input.echoMode() == QLineEdit.EchoMode.Password:
            self.password_input.setEchoMode(QLineEdit.EchoMode.Normal)
            self.btn_toggle.setText("Hide")
        else:
            self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
            self.btn_toggle.setText("Show")

    def _selected_label(self) -> str:
        for name, rb in self._label_radios.items():
            if rb.isChecked():
                if name == "Custom":
                    return self.custom_label_input.text().strip()
                return name
        return ""

    def _on_save(self) -> None:
        if self.mode == "new" and self.service_input and not self.service_input.text().strip():
            QMessageBox.warning(self, "Missing Field", "Service / App name is required.")
            return
        if not self.username_input.text().strip():
            QMessageBox.warning(self, "Missing Field", "Username is required.")
            return
        if not self.password_input.text():
            QMessageBox.warning(self, "Missing Field", "Password is required.")
            return
        self.accept()

    def data(self) -> dict:
        if self.mode == "add_account" and self.target_service is not None:
            return {
                "service_name": self.target_service.name,
                "category": self.target_service.category,
                "domains": list(self.target_service.domains),
                "username": self.username_input.text().strip(),
                "password": self.password_input.text(),
                "label": self._selected_label(),
                "notes": self.notes_input.text().strip(),
            }
        domains = (
            [d.strip() for d in self.domain_input.text().split(",") if d.strip()]
            if self.domain_input is not None
            else []
        )
        category = "web"
        if self.cat_app_radio and self.cat_app_radio.isChecked():
            category = "app"
        elif self.target_service is not None:
            category = self.target_service.category
        service_name = (
            self.service_input.text().strip()
            if self.service_input is not None
            else (self.target_service.name if self.target_service else "")
        )
        return {
            "service_name": service_name,
            "category": category,
            "domains": domains,
            "username": self.username_input.text().strip(),
            "password": self.password_input.text(),
            "label": self._selected_label(),
            "notes": self.notes_input.text().strip(),
        }


class AegisWindow(QMainWindow):
    """AEGIS — 1Password-inspired 3-pane personal Linux password manager."""

    def __init__(self, session: VaultSession) -> None:
        super().__init__()
        self.session = session
        self._active_category: str = "all"  # "all" | "web" | "app"
        self._sidebar_collapsed: bool = False
        self._selected_service_id: Optional[str] = None
        self._revealed_entry_ids: set[str] = set()
        self._decrypted_cache: dict[str, CredentialEntry] = {}
        self._last_index_mtime: int = self._read_index_mtime()

        self.setWindowTitle(f"{APP_NAME} — {APP_TAGLINE}")
        self.resize(1120, 690)
        self._build_ui()

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._on_tick)
        self._timer.start(1000)

        if not self.session.is_initialized():
            self._run_first_time_setup()

        self._refresh_services()
        self._update_status_ui()

    def closeEvent(self, event: QCloseEvent) -> None:
        self.session.lock()
        self._revealed_entry_ids.clear()
        self._decrypted_cache.clear()
        super().closeEvent(event)

    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # --- Minimal Top Header (☰ BEFORE AEGIS) ---
        header = QFrame()
        header.setObjectName("headerBar")
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(14, 10, 16, 10)
        h_layout.setSpacing(12)

        # 3-line dropdown menu FIRST (before AEGIS)
        self.btn_menu = QPushButton("☰")
        self.btn_menu.setObjectName("menuBtn")
        self.btn_menu.setToolTip("AEGIS Menu — Tools, Backup & Security Settings")
        self.btn_menu.setFixedWidth(40)

        self.main_menu = QMenu(self)
        self.act_lock_toggle = self.main_menu.addAction("Unlock Vault", self._toggle_lock)
        self.main_menu.addAction("Password Generator...", self._on_open_generator)
        self.main_menu.addSeparator()
        self.main_menu.addAction("Change Master Password...", self._on_change_master)
        self.main_menu.addAction("Export Encrypted Backup...", self._on_export_backup)
        self.main_menu.addAction("Restore Encrypted Backup...", self._on_import_backup)
        self.main_menu.addSeparator()
        self.main_menu.addAction("Security Settings...", self._on_open_settings)
        self.btn_menu.setMenu(self.main_menu)
        h_layout.addWidget(self.btn_menu)

        # Brand block
        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        brand_row.addWidget(_make_monogram_label("A", 34))
        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        title_lbl = QLabel(APP_NAME)
        title_lbl.setObjectName("brandTitle")
        tagline_lbl = QLabel(APP_TAGLINE)
        tagline_lbl.setObjectName("brandTagline")
        brand_text.addWidget(title_lbl)
        brand_text.addWidget(tagline_lbl)
        brand_row.addLayout(brand_text)
        h_layout.addLayout(brand_row)

        h_layout.addSpacing(12)

        # Centered search bar
        self.search_input = QLineEdit()
        self.search_input.setObjectName("searchBox")
        self.search_input.setPlaceholderText("Search services, domains, or usernames...")
        self.search_input.setMinimumWidth(260)
        self.search_input.setMaximumWidth(440)
        self.search_input.textChanged.connect(self._refresh_services)
        h_layout.addWidget(self.search_input, 1)

        h_layout.addStretch()

        # Compact status pill (click to lock/unlock)
        self.status_btn = QPushButton("Locked")
        self.status_btn.setObjectName("statusLocked")
        self.status_btn.setToolTip("Click to unlock or lock AEGIS")
        self.status_btn.clicked.connect(self._toggle_lock)
        h_layout.addWidget(self.status_btn)

        # Primary + New action (strictly for new service/app)
        self.btn_new = QPushButton("+ New")
        self.btn_new.setToolTip("Add a new service or application vault")
        self.btn_new.clicked.connect(self._on_new_service_credential)
        h_layout.addWidget(self.btn_new)

        outer.addWidget(header)

        # --- 3-Pane Body (Collapsible Library Rail | Service List | Detail Inspector) ---
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setHandleWidth(1)

        # Pane 1: Collapsible Left Navigation Sidebar
        self.nav_rail = QFrame()
        self.nav_rail.setObjectName("navRail")
        self.nav_rail.setMinimumWidth(195)
        self.nav_rail.setMaximumWidth(250)
        nav_layout = QVBoxLayout(self.nav_rail)
        nav_layout.setContentsMargins(10, 12, 10, 12)
        nav_layout.setSpacing(6)

        rail_hdr = QHBoxLayout()
        rail_hdr.setContentsMargins(12, 0, 10, 4)
        sec_lbl = QLabel("VAULTS")
        sec_lbl.setObjectName("railSectionLabel")
        rail_hdr.addWidget(sec_lbl)
        rail_hdr.addStretch()
        self.btn_collapse_rail = QPushButton("❮")
        self.btn_collapse_rail.setObjectName("collapseBtn")
        self.btn_collapse_rail.setFixedSize(28, 26)
        self.btn_collapse_rail.setToolTip("Collapse sidebar")
        self.btn_collapse_rail.clicked.connect(self._toggle_sidebar)
        rail_hdr.addWidget(self.btn_collapse_rail)
        nav_layout.addLayout(rail_hdr)

        self.nav_all = SidebarNavItem("All Accounts", lambda: self._select_category("all"))
        self.nav_web = SidebarNavItem("Web Logins", lambda: self._select_category("web"))
        self.nav_app = SidebarNavItem("Desktop & Apps", lambda: self._select_category("app"))
        nav_layout.addWidget(self.nav_all)
        nav_layout.addWidget(self.nav_web)
        nav_layout.addWidget(self.nav_app)
        nav_layout.addStretch()

        # Subtle Isolated Storage summary card
        storage_card = QFrame()
        storage_card.setObjectName("storageCard")
        sc_lay = QVBoxLayout(storage_card)
        sc_lay.setContentsMargins(12, 10, 12, 10)
        sc_lay.setSpacing(4)
        sc_title = QLabel("ISOLATED STORAGE")
        sc_title.setStyleSheet("color: #9da7b3; font-size: 12.5px; font-weight: 700; letter-spacing: 0.7px;")
        self.rail_footer = QLabel("0 encrypted vaults")
        self.rail_footer.setStyleSheet("color: #f0f6fc; font-size: 14px; font-weight: 600;")
        sc_sub = QLabel("AES-256-GCM · scrypt")
        sc_sub.setStyleSheet("color: #9da7b3; font-size: 13px;")
        sc_lay.addWidget(sc_title)
        sc_lay.addWidget(self.rail_footer)
        sc_lay.addWidget(sc_sub)
        nav_layout.addWidget(storage_card)

        self.splitter.addWidget(self.nav_rail)

        # Pane 2: Middle Service List (includes ❯ expand button when sidebar is collapsed)
        list_pane = QFrame()
        list_pane.setObjectName("listPane")
        list_pane.setMinimumWidth(250)
        list_layout = QVBoxLayout(list_pane)
        list_layout.setContentsMargins(6, 10, 6, 6)
        list_layout.setSpacing(4)

        list_hdr = QHBoxLayout()
        list_hdr.setContentsMargins(6, 0, 6, 4)
        self.btn_expand_rail = QPushButton("❯")
        self.btn_expand_rail.setObjectName("collapseBtn")
        self.btn_expand_rail.setFixedSize(28, 26)
        self.btn_expand_rail.setToolTip("Expand sidebar")
        self.btn_expand_rail.clicked.connect(self._toggle_sidebar)
        self.btn_expand_rail.setVisible(False)
        list_hdr.addWidget(self.btn_expand_rail)

        self.list_heading_lbl = QLabel("ALL ACCOUNTS")
        self.list_heading_lbl.setObjectName("railSectionLabel")
        list_hdr.addWidget(self.list_heading_lbl)
        list_hdr.addStretch()
        list_layout.addLayout(list_hdr)

        self.service_list = QListWidget()
        self.service_list.setObjectName("serviceList")
        self.service_list.setIconSize(QSize(32, 32))
        self.service_list.setSpacing(2)
        self.service_list.currentItemChanged.connect(self._on_service_selected)
        list_layout.addWidget(self.service_list)

        self.splitter.addWidget(list_pane)

        # Pane 3: Right Detail Inspector
        detail_pane = QFrame()
        detail_pane.setObjectName("detailPane")
        detail_outer = QVBoxLayout(detail_pane)
        detail_outer.setContentsMargins(0, 0, 0, 0)

        self.detail_scroll = QScrollArea()
        self.detail_scroll.setWidgetResizable(True)
        self.detail_container = QWidget()
        self.detail_container.setObjectName("detailContainer")
        self.detail_layout = QVBoxLayout(self.detail_container)
        self.detail_layout.setContentsMargins(28, 24, 28, 24)
        self.detail_layout.setSpacing(16)
        self.detail_scroll.setWidget(self.detail_container)
        detail_outer.addWidget(self.detail_scroll)

        self.splitter.addWidget(detail_pane)
        self.splitter.setSizes([210, 290, 620])
        outer.addWidget(self.splitter, 1)

        # Subtle bottom status strip
        footer = QFrame()
        footer.setObjectName("footerBar")
        f_layout = QHBoxLayout(footer)
        f_layout.setContentsMargins(16, 6, 16, 6)
        self.footer_label = QLabel(
            "Locked passwords display as a random number of asterisks and are never decrypted."
        )
        self.footer_label.setStyleSheet("color: #9da7b3; font-size: 13px;")
        f_layout.addWidget(self.footer_label)
        outer.addWidget(footer)

        self._update_nav_styles()

    def _toggle_sidebar(self) -> None:
        self._sidebar_collapsed = not self._sidebar_collapsed
        self.nav_rail.setVisible(not self._sidebar_collapsed)
        self.btn_expand_rail.setVisible(self._sidebar_collapsed)

    def _select_category(self, category: str) -> None:
        self._active_category = category
        titles = {"all": "ALL ACCOUNTS", "web": "WEB LOGINS", "app": "DESKTOP & APPS"}
        self.list_heading_lbl.setText(titles.get(category, "ALL ACCOUNTS"))
        self._update_nav_styles()
        self._refresh_services()

    def _update_nav_styles(self) -> None:
        self.nav_all.set_active(self._active_category == "all")
        self.nav_web.set_active(self._active_category == "web")
        self.nav_app.set_active(self._active_category == "app")

    def _mask_password(self) -> str:
        cfg = self.session.config
        return random_asterisk_mask(cfg.mask_min_asterisks, cfg.mask_max_asterisks)

    def _run_first_time_setup(self) -> None:
        dlg = MasterPasswordDialog(self, setup_mode=True)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            try:
                self.session.initialize(dlg.password())
            except VaultError as exc:
                QMessageBox.critical(self, "Initialization Failed", str(exc))

    def _ensure_unlocked(self) -> bool:
        if not self.session.is_initialized():
            self._run_first_time_setup()
            return self.session.is_unlocked()
        if self.session.is_unlocked():
            return True
        dlg = MasterPasswordDialog(self, setup_mode=False)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return False
        try:
            self.session.unlock(dlg.password())
            self._update_status_ui()
            return True
        except RateLimitError as exc:
            QMessageBox.warning(self, "Rate Limited", str(exc))
            return False
        except AuthenticationError:
            QMessageBox.warning(self, "Access Denied", "Incorrect master password.")
            return False

    def _toggle_lock(self) -> None:
        if self.session.is_unlocked():
            self._lock_now()
        else:
            if self._ensure_unlocked():
                self._render_detail()

    def _lock_now(self) -> None:
        self.session.lock()
        self._revealed_entry_ids.clear()
        self._decrypted_cache.clear()
        self._update_status_ui()
        self._render_detail()
        self.footer_label.setText("AEGIS locked. In-memory secrets and clipboard cleared.")

    def _read_index_mtime(self) -> int:
        try:
            return self.session.storage.index_file.stat().st_mtime_ns
        except OSError:
            return 0

    def _on_tick(self) -> None:
        was_unlocked = bool(self._decrypted_cache or self._revealed_entry_ids)
        if not self.session.is_unlocked() and was_unlocked:
            self._revealed_entry_ids.clear()
            self._decrypted_cache.clear()
            self._render_detail()

        # Auto-refresh if the browser extension or CLI modified vaults on disk
        current_mtime = self._read_index_mtime()
        if current_mtime and current_mtime != self._last_index_mtime:
            self._last_index_mtime = current_mtime
            self._decrypted_cache.clear()
            self._refresh_services()
            self._render_detail()
            self.footer_label.setText("Synced vault changes from disk.")

        self._update_status_ui()

    def _update_status_ui(self) -> None:
        if self.session.is_unlocked():
            rem = self.session.remaining_seconds()
            mins, secs = divmod(rem, 60)
            self.status_btn.setText(f"Unlocked · {mins:02d}:{secs:02d}")
            self.status_btn.setObjectName("statusUnlocked")
            self.act_lock_toggle.setText("Lock Vault Now")
        else:
            self.status_btn.setText("Locked")
            self.status_btn.setObjectName("statusLocked")
            self.act_lock_toggle.setText("Unlock Vault")
        self.status_btn.style().unpolish(self.status_btn)
        self.status_btn.style().polish(self.status_btn)

    def _refresh_services(self) -> None:
        self.service_list.clear()
        if not self.session.is_initialized():
            self._render_detail()
            return

        all_services = self.session.list_services()
        web_count = sum(1 for s in all_services if s.category == "web")
        app_count = sum(1 for s in all_services if s.category == "app")

        self.nav_all.set_count(len(all_services))
        self.nav_web.set_count(web_count)
        self.nav_app.set_count(app_count)
        n = len(all_services)
        self.rail_footer.setText(f"{n} encrypted vault" if n == 1 else f"{n} encrypted vaults")

        query = self.search_input.text().strip().lower()
        for svc in all_services:
            if self._active_category != "all" and svc.category != self._active_category:
                continue
            usernames = " ".join(e.get("username", "") for e in svc.entry_summaries)
            haystack = " ".join([svc.name, svc.category, *svc.domains, usernames]).lower()
            if query and query not in haystack:
                continue

            sub = svc.domains[0] if svc.domains else ("Desktop App" if svc.category == "app" else "Web Login")
            count = len(svc.entry_summaries)
            acct_txt = f"{count} account" if count == 1 else f"{count} accounts"
            item = QListWidgetItem(_make_monogram_icon(svc.name, 32), f"{svc.name}\n{sub} · {acct_txt}")
            item.setData(Qt.ItemDataRole.UserRole, svc.service_id)
            item.setToolTip(f"Isolated vault: {svc.vault_file}")
            self.service_list.addItem(item)
            if svc.service_id == self._selected_service_id:
                self.service_list.setCurrentItem(item)

        if self.service_list.count() > 0 and self.service_list.currentItem() is None:
            self.service_list.setCurrentRow(0)
        elif self.service_list.count() == 0:
            self._selected_service_id = None
            self._render_detail()

    def _on_service_selected(
        self, current: Optional[QListWidgetItem], _prev: Optional[QListWidgetItem]
    ) -> None:
        self._revealed_entry_ids.clear()
        self._decrypted_cache.clear()
        self._selected_service_id = (
            current.data(Qt.ItemDataRole.UserRole) if current is not None else None
        )
        self._render_detail()

    def _clear_detail_layout(self) -> None:
        while self.detail_layout.count():
            item = self.detail_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

    def _render_detail(self) -> None:
        self._clear_detail_layout()

        if not self._selected_service_id or not self.session.is_initialized():
            empty_box = QWidget()
            eb = QVBoxLayout(empty_box)
            eb.setAlignment(Qt.AlignmentFlag.AlignCenter)
            eb.setSpacing(10)
            eb.addStretch()
            eb.addWidget(_make_monogram_label("A", 56), alignment=Qt.AlignmentFlag.AlignCenter)
            lbl_title = QLabel(APP_NAME)
            lbl_title.setStyleSheet("font-size: 20px; font-weight: 800; letter-spacing: 1.5px;")
            eb.addWidget(lbl_title, alignment=Qt.AlignmentFlag.AlignCenter)
            lbl_sub = QLabel(
                "Select a service from the list or click + New to create an isolated service vault."
            )
            lbl_sub.setStyleSheet("color: #7d8590;")
            eb.addWidget(lbl_sub, alignment=Qt.AlignmentFlag.AlignCenter)
            cta = QPushButton("+ New Service / Credential")
            cta.clicked.connect(self._on_new_service_credential)
            eb.addWidget(cta, alignment=Qt.AlignmentFlag.AlignCenter)
            eb.addStretch()
            self.detail_layout.addWidget(empty_box, 1)
            return

        svc = self.session.find_service(self._selected_service_id)
        if not svc:
            return

        # --- Service Group Header ---
        hdr = QWidget()
        hdr_layout = QHBoxLayout(hdr)
        hdr_layout.setContentsMargins(0, 0, 0, 6)
        hdr_layout.setSpacing(14)

        hdr_layout.addWidget(_make_monogram_label(svc.name, 48))

        title_col = QVBoxLayout()
        title_col.setSpacing(4)
        svc_title = QLabel(svc.name)
        svc_title.setStyleSheet("font-size: 20px; font-weight: 700; color: #f0f6fc;")
        title_col.addWidget(svc_title)

        pills_row = QHBoxLayout()
        pills_row.setSpacing(6)
        for dom in svc.domains:
            dp = QLabel(dom)
            dp.setObjectName("domainPill")
            pills_row.addWidget(dp)
        vp = QLabel(f"Vault: {svc.vault_file}")
        vp.setObjectName("vaultPill")
        pills_row.addWidget(vp)
        pills_row.addStretch()
        title_col.addLayout(pills_row)

        hdr_layout.addLayout(title_col, 1)

        # + Add Account strictly adds an account under THIS service group
        btn_add_acct = QPushButton("+ Add Account")
        btn_add_acct.setObjectName("secondary")
        btn_add_acct.setToolTip(f"Add another account under {svc.name}")
        btn_add_acct.clicked.connect(self._on_add_account_to_service)
        hdr_layout.addWidget(btn_add_acct, alignment=Qt.AlignmentFlag.AlignTop)

        self.detail_layout.addWidget(hdr)

        # --- Grouped Account Cards ---
        views = self.session.get_masked_views(service_id=svc.service_id)
        for view in views:
            self.detail_layout.addWidget(self._build_credential_card(view))

        self.detail_layout.addStretch()

    def _build_credential_card(self, view: MaskedEntryView) -> QFrame:
        card = QFrame()
        card.setObjectName("credCard")
        c_layout = QVBoxLayout(card)
        c_layout.setContentsMargins(16, 14, 16, 14)
        c_layout.setSpacing(10)

        top = QHBoxLayout()
        heading = view.label if view.label else "Account"
        lbl_head = QLabel(heading)
        lbl_head.setStyleSheet("color: #adbac7; font-size: 13px; font-weight: 700;")
        top.addWidget(lbl_head)
        top.addStretch()

        btn_edit = QPushButton("Edit")
        btn_edit.setObjectName("ghostBtn")
        btn_edit.clicked.connect(lambda _=False, eid=view.entry_id: self._on_edit_entry(eid))
        top.addWidget(btn_edit)

        btn_del = QPushButton("Delete")
        btn_del.setObjectName("dangerGhost")
        btn_del.clicked.connect(lambda _=False, eid=view.entry_id: self._on_delete_entry(eid))
        top.addWidget(btn_del)
        c_layout.addLayout(top)

        # Username field row
        user_row = QFrame()
        user_row.setObjectName("fieldRow")
        ur_layout = QHBoxLayout(user_row)
        ur_layout.setContentsMargins(12, 8, 10, 8)
        u_col = QVBoxLayout()
        u_col.setSpacing(2)
        u_lbl = QLabel("USERNAME")
        u_lbl.setObjectName("fieldLabel")
        u_val = QLabel(view.username)
        u_val.setObjectName("fieldValue")
        u_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        u_col.addWidget(u_lbl)
        u_col.addWidget(u_val)
        ur_layout.addLayout(u_col, 1)

        btn_copy_user = QPushButton("Copy")
        btn_copy_user.setObjectName("ghostBtn")
        btn_copy_user.clicked.connect(lambda _=False, u=view.username: self._on_copy_username(u))
        ur_layout.addWidget(btn_copy_user)
        c_layout.addWidget(user_row)

        # Password field row
        is_revealed = (
            self.session.is_unlocked()
            and view.entry_id in self._revealed_entry_ids
            and view.entry_id in self._decrypted_cache
        )
        pw_text = (
            self._decrypted_cache[view.entry_id].password
            if is_revealed
            else self._mask_password()
        )

        pw_row = QFrame()
        pw_row.setObjectName("fieldRow")
        pr_layout = QHBoxLayout(pw_row)
        pr_layout.setContentsMargins(12, 8, 10, 8)
        p_col = QVBoxLayout()
        p_col.setSpacing(2)
        p_lbl = QLabel("PASSWORD" if is_revealed else "PASSWORD (PROTECTED)")
        p_lbl.setObjectName("fieldLabel")
        p_val = QLabel(pw_text)
        p_val.setObjectName("passwordValue")
        p_val.setWordWrap(True)
        p_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        p_col.addWidget(p_lbl)
        p_col.addWidget(p_val)
        pr_layout.addLayout(p_col, 1)

        btn_reveal = QPushButton("Hide" if is_revealed else "Reveal")
        btn_reveal.setObjectName("ghostBtn")
        btn_reveal.clicked.connect(lambda _=False, eid=view.entry_id: self._on_reveal_toggle(eid))
        pr_layout.addWidget(btn_reveal)

        btn_copy_pw = QPushButton("Copy")
        btn_copy_pw.clicked.connect(lambda _=False, eid=view.entry_id: self._on_copy_entry(eid))
        pr_layout.addWidget(btn_copy_pw)
        c_layout.addWidget(pw_row)

        if is_revealed and self._decrypted_cache[view.entry_id].notes:
            notes_row = QFrame()
            notes_row.setObjectName("fieldRow")
            nr_layout = QVBoxLayout(notes_row)
            nr_layout.setContentsMargins(12, 8, 12, 8)
            nr_layout.setSpacing(2)
            n_lbl = QLabel("ENCRYPTED NOTES")
            n_lbl.setObjectName("fieldLabel")
            n_val = QLabel(self._decrypted_cache[view.entry_id].notes)
            n_val.setObjectName("fieldValue")
            n_val.setWordWrap(True)
            nr_layout.addWidget(n_lbl)
            nr_layout.addWidget(n_val)
            c_layout.addWidget(notes_row)

        return card

    def _load_decrypted_service(self) -> bool:
        if not self._selected_service_id:
            return False
        if not self._ensure_unlocked():
            return False
        try:
            entries = self.session.get_service_entries(self._selected_service_id)
            self._decrypted_cache = {e.entry_id: e for e in entries}
            return True
        except (SessionLockedError, AuthenticationError, VaultError) as exc:
            QMessageBox.warning(self, "Error", str(exc))
            return False

    def _on_reveal_toggle(self, entry_id: str) -> None:
        if entry_id in self._revealed_entry_ids:
            self._revealed_entry_ids.remove(entry_id)
            self._render_detail()
            return
        if not self._load_decrypted_service():
            return
        self._revealed_entry_ids.add(entry_id)
        self._render_detail()

    def _on_copy_username(self, username: str) -> None:
        if copy_secret_to_clipboard(username, clear_after_seconds=0):
            self.footer_label.setText(f"Copied username '{username}' to clipboard.")

    def _on_copy_entry(self, entry_id: str) -> None:
        if not self._load_decrypted_service():
            return
        entry = self._decrypted_cache.get(entry_id)
        if not entry:
            return
        secs = self.session.config.clipboard_clear_seconds
        if copy_secret_to_clipboard(entry.password, clear_after_seconds=secs):
            self.footer_label.setText(
                f"Copied password for '{entry.username}' (auto-clears in {secs}s or on Lock)."
            )
        else:
            QMessageBox.warning(
                self, "Clipboard Error", "No Linux clipboard tool found (xclip/xsel/wl-copy)."
            )

    def _on_new_service_credential(self) -> None:
        """Top-bar + New: always opens a blank dialog for a new service or credential."""
        if not self._ensure_unlocked():
            return
        dlg = CredentialDialog(self.session, self, mode="new")
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        d = dlg.data()
        try:
            meta, _entry = self.session.add_credential(**d)
            self._selected_service_id = meta.service_id
            self._refresh_services()
            self._render_detail()
            self.footer_label.setText(f"Saved in isolated vault: {meta.vault_file}")
        except VaultError as exc:
            QMessageBox.warning(self, "Save Failed", str(exc))

    def _on_add_account_to_service(self) -> None:
        """Detail-pane + Add Account: strictly adds an account under the selected service."""
        if not self._selected_service_id or not self._ensure_unlocked():
            return
        svc = self.session.find_service(self._selected_service_id)
        if not svc:
            return
        dlg = CredentialDialog(self.session, self, mode="add_account", target_service=svc)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        d = dlg.data()
        try:
            meta, _entry = self.session.add_credential(**d)
            self._decrypted_cache.clear()
            self._selected_service_id = meta.service_id
            self._refresh_services()
            self._render_detail()
            self.footer_label.setText(f"Added account to {meta.name} ({meta.vault_file}).")
        except VaultError as exc:
            QMessageBox.warning(self, "Save Failed", str(exc))

    def _on_edit_entry(self, entry_id: str) -> None:
        if not self._selected_service_id or not self._load_decrypted_service():
            return
        svc = self.session.find_service(self._selected_service_id)
        entry = self._decrypted_cache.get(entry_id)
        if not svc or not entry:
            return
        dlg = CredentialDialog(
            self.session,
            self,
            mode="edit",
            target_service=svc,
            edit_entry=entry,
        )
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        d = dlg.data()
        try:
            self.session.update_credential(
                svc.service_id,
                entry_id,
                username=d["username"],
                password=d["password"],
                label=d["label"],
                notes=d["notes"],
                domains=d["domains"],
            )
            self._decrypted_cache.clear()
            self._revealed_entry_ids.discard(entry_id)
            self._refresh_services()
            self._render_detail()
            self.footer_label.setText(f"Updated credential in isolated vault: {svc.vault_file}")
        except VaultError as exc:
            QMessageBox.warning(self, "Update Failed", str(exc))

    def _on_delete_entry(self, entry_id: str) -> None:
        if not self._selected_service_id:
            return
        if not self._ensure_unlocked():
            return
        reply = QMessageBox.question(
            self,
            "Delete Credential",
            "Permanently delete this credential from its isolated service vault?",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            self.session.delete_entry(self._selected_service_id, entry_id)
            self._revealed_entry_ids.discard(entry_id)
            self._decrypted_cache.pop(entry_id, None)
            self._refresh_services()
            self._render_detail()
        except VaultError as exc:
            QMessageBox.warning(self, "Delete Failed", str(exc))

    def _on_open_generator(self) -> None:
        PasswordGeneratorDialog(self.session, parent=self).exec()

    def _on_change_master(self) -> None:
        if not self.session.is_initialized():
            return
        dlg = ChangeMasterDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        old_pw, new_pw = dlg.values()
        try:
            count = self.session.change_master_password(old_pw, new_pw)
            self._update_status_ui()
            QMessageBox.information(
                self,
                "Master Password Updated",
                f"Master password changed successfully.\nRe-encrypted {count} isolated vault(s).",
            )
        except (AuthenticationError, VaultError) as exc:
            QMessageBox.warning(self, "Change Failed", str(exc))

    def _on_export_backup(self) -> None:
        if not self._ensure_unlocked():
            return
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Encrypted Backup",
            str(Path.home() / "aegis-backup.vgbackup"),
            "AEGIS Backup (*.vgbackup);;All Files (*)",
        )
        if not path:
            return
        try:
            count = self.session.export_encrypted_backup(Path(path))
            QMessageBox.information(
                self,
                "Backup Exported",
                f"Exported {count} credential(s) into encrypted backup:\n{path}",
            )
        except VaultError as exc:
            QMessageBox.warning(self, "Backup Failed", str(exc))

    def _on_import_backup(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Restore Encrypted Backup",
            str(Path.home()),
            "AEGIS Backup (*.vgbackup);;All Files (*)",
        )
        if not path:
            return
        if self.session.is_initialized() and not self._ensure_unlocked():
            return
        pw_dlg = MasterPasswordDialog(
            self,
            setup_mode=False,
            title="Backup Password",
            prompt_text="Enter the master password used to encrypt this backup file:",
        )
        if pw_dlg.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            svcs, entries = self.session.import_encrypted_backup(Path(path), pw_dlg.password())
            self._refresh_services()
            self._render_detail()
            QMessageBox.information(
                self,
                "Backup Restored",
                f"Restored {entries} credential(s) across {svcs} isolated vault(s).",
            )
        except (AuthenticationError, VaultError) as exc:
            QMessageBox.warning(self, "Restore Failed", str(exc))

    def _on_open_settings(self) -> None:
        dlg = SettingsDialog(self.session, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._update_status_ui()
            self._render_detail()
            cfg = self.session.config
            self.footer_label.setText(
                f"Security settings saved (auto-lock: {cfg.auto_lock_seconds}s, "
                f"clipboard: {cfg.clipboard_clear_seconds}s, mask: {cfg.mask_min_asterisks}-{cfg.mask_max_asterisks}*)."
            )


def launch_gui(data_dir: Optional[Path] = None) -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setStyleSheet(AEGIS_STYLESHEET)
    session = VaultSession(storage=VaultStorage(data_dir=data_dir))
    window = AegisWindow(session)
    window.show()
    return app.exec()
