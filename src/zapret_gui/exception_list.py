import ipaddress
import re
from pathlib import PureWindowsPath
from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLayout,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from .interface_text import tr
from .vpn_config import domain_suffixes


class ExceptionList(QWidget):
    changed = Signal()

    def __init__(self, sites, saved, legacy):
        super().__init__()
        self.sites = sites
        self.entries = []
        self.layout_box = QVBoxLayout(self)
        self.input = QPlainTextEdit()
        self.layout_box.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        self.input.setFixedHeight(82)
        self.input.setPlaceholderText(
            tr("Домены, ссылки или IP — по одному в строке")
            if sites
            else tr("Имена приложений — по одному в строке")
        )
        self.layout_box.addWidget(self.input)
        self.subdomains = QCheckBox(tr("Включая поддомены"))
        self.subdomains.setChecked(True)
        self.subdomains.setMinimumHeight(28)
        if sites:
            self.layout_box.addWidget(self.subdomains)
        button = QPushButton(tr("Добавить адреса") if sites else tr("Добавить приложения"))
        button.setMinimumHeight(38)
        button.clicked.connect(self.submit)
        self.layout_box.addWidget(button)
        for entry in (
            saved
            if saved is not None
            else [{"value": v.strip(), "enabled": True, "suffix": True} for v in legacy.split(",") if v.strip()]
        ):
            if isinstance(entry, dict) and entry.get("value"):
                self.row(
                    {
                        "value": str(entry["value"]),
                        "enabled": bool(entry.get("enabled", True)),
                        "suffix": bool(entry.get("suffix", True)),
                    }
                )

    def submit(self):
        try:
            self.add_values(re.split(r"[,;\n]+", self.input.toPlainText()))
            self.input.clear()
        except ValueError as exc:
            QMessageBox.warning(self, tr("Исключения"), str(exc))

    def add_values(self, values):
        additions = []
        for raw in values:
            value = raw.strip()
            if not value:
                continue
            if self.sites:
                try:
                    value = str(ipaddress.ip_network(value, strict=False))
                except ValueError:
                    value = domain_suffixes(value)[0]
            else:
                value = PureWindowsPath(value.strip('"')).name
                if not value.lower().endswith(".exe"):
                    raise ValueError("Укажите имя приложения с расширением .exe")
            entry = dict(value=value, enabled=True, suffix=self.sites and self.subdomains.isChecked())
            if not any(
                e["value"].casefold() == value.casefold() and (not self.sites or e["suffix"] == entry["suffix"])
                for e in self.entries + additions
            ):
                additions.append(entry)
        for entry in additions:
            self.row(entry)
        self.changed.emit()

    def row(self, entry):
        self.entries.append(entry)
        panel = QWidget()
        layout = QHBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        check = QCheckBox(entry["value"])
        check.setChecked(entry["enabled"])
        check.setMinimumHeight(34)

        def toggle(enabled):
            entry["enabled"] = enabled
            self.changed.emit()

        check.toggled.connect(toggle)
        layout.addWidget(check, 1)
        if self.sites and "/" not in entry["value"]:
            layout.addWidget(QLabel(tr("с поддоменами") if entry["suffix"] else tr("только домен")))
        remove = QPushButton(tr("Удалить"))

        def drop():
            self.entries.remove(entry)
            panel.hide()
            panel.deleteLater()
            self.changed.emit()

        remove.clicked.connect(drop)
        layout.addWidget(remove)
        self.layout_box.addWidget(panel)

    def text(self):
        return ", ".join(e["value"] for e in self.entries if e["enabled"])
