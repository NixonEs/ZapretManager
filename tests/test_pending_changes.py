from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from PySide6.QtWidgets import QApplication, QPushButton

from zapret_gui.pending_changes import (
    PendingChange,
    PendingChangeManager,
    PendingChangesBar,
    PendingChangesDialog,
    format_pending_count,
)


def _get_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


class TestFormatPendingCount(unittest.TestCase):
    def test_russian_pluralization(self) -> None:
        cases = [
            (0, "0 правок"),
            (1, "1 правка"),
            (2, "2 правки"),
            (3, "3 правки"),
            (4, "4 правки"),
            (5, "5 правок"),
            (11, "11 правок"),
            (12, "12 правок"),
            (14, "14 правок"),
            (21, "21 правка"),
            (22, "22 правки"),
            (25, "25 правок"),
            (101, "101 правка"),
            (111, "111 правок"),
        ]
        for count, expected in cases:
            with self.subTest(count=count):
                self.assertEqual(format_pending_count(count), expected)


class TestPendingChangeManager(unittest.TestCase):
    def setUp(self) -> None:
        _get_app()
        self.mgr = PendingChangeManager()
        self.emitted: list[int] = []
        self.mgr.changed.connect(self.emitted.append)

    def test_stage_and_basic_queries(self) -> None:
        self.assertEqual(self.mgr.count(), 0)
        self.assertFalse(self.mgr.has_pending())
        self.assertEqual(self.mgr.items(), [])

        self.mgr.stage(
            PendingChange(
                key="mode",
                label="Режим обхода",
                old_display="general",
                new_display="alt1",
                apply_fn=lambda: (True, "ok"),
            )
        )
        self.assertEqual(self.mgr.count(), 1)
        self.assertTrue(self.mgr.has_pending())
        self.assertEqual(self.emitted, [1])
        item = self.mgr.items()[0]
        self.assertEqual(item.key, "mode")
        self.assertEqual(item.old_display, "general")
        self.assertEqual(item.new_display, "alt1")
        self.assertTrue(item.needs_zapret_restart)
        self.assertFalse(item.needs_vpn_restart)

    def test_stage_same_old_and_new_initially_is_ignored(self) -> None:
        self.mgr.stage(
            PendingChange(
                key="noop",
                label="Без изменений",
                old_display="v1",
                new_display="v1",
                apply_fn=lambda: (True, "ok"),
            )
        )
        self.assertEqual(self.mgr.count(), 0)
        self.assertEqual(self.emitted, [])

    def test_deduplication_preserves_original_old_and_rollback(self) -> None:
        calls: list[str] = []
        rb_original = lambda: calls.append("orig")
        rb_second = lambda: calls.append("second")
        apply_second = lambda: (True, "applied-v2")

        self.mgr.stage(
            PendingChange(
                key="dns",
                label="DNS",
                old_display="1.1.1.1",
                new_display="8.8.8.8",
                apply_fn=lambda: (True, "applied-v1"),
                rollback_fn=rb_original,
                needs_zapret_restart=True,
                needs_vpn_restart=False,
            )
        )
        self.mgr.stage(
            PendingChange(
                key="dns",
                label="DNS сервер",
                old_display="8.8.8.8",
                new_display="9.9.9.9",
                apply_fn=apply_second,
                rollback_fn=rb_second,
                needs_zapret_restart=False,
                needs_vpn_restart=True,
            )
        )

        self.assertEqual(self.mgr.count(), 1)
        item = self.mgr.items()[0]
        self.assertEqual(item.label, "DNS сервер")
        self.assertEqual(item.old_display, "1.1.1.1")
        self.assertEqual(item.new_display, "9.9.9.9")
        self.assertIs(item.apply_fn, apply_second)
        self.assertIs(item.rollback_fn, rb_original)
        self.assertFalse(item.needs_zapret_restart)
        self.assertTrue(item.needs_vpn_restart)

        self.mgr.rollback_one("dns")
        self.assertEqual(calls, ["orig"])
        self.assertEqual(self.mgr.count(), 0)

    def test_auto_removal_when_reverted_to_original_value(self) -> None:
        rb = mock.Mock()
        self.mgr.stage(
            PendingChange(
                key="game_filter",
                label="Game Filter",
                old_display="выкл",
                new_display="вкл",
                apply_fn=lambda: (True, "ok"),
                rollback_fn=rb,
            )
        )
        self.assertEqual(self.mgr.count(), 1)

        self.mgr.stage(
            PendingChange(
                key="game_filter",
                label="Game Filter",
                old_display="вкл",
                new_display="выкл",
                apply_fn=lambda: (True, "ok"),
            )
        )
        self.assertEqual(self.mgr.count(), 0)
        self.assertFalse(self.mgr.has_pending())
        self.assertEqual(self.emitted, [1, 0])
        rb.assert_not_called()

    def test_remove_and_clear_do_not_call_rollback(self) -> None:
        rb1 = mock.Mock()
        rb2 = mock.Mock()
        self.mgr.stage(
            PendingChange(
                key="a",
                label="A",
                old_display="1",
                new_display="2",
                apply_fn=lambda: (True, "a"),
                rollback_fn=rb1,
            )
        )
        self.mgr.stage(
            PendingChange(
                key="b",
                label="B",
                old_display="1",
                new_display="2",
                apply_fn=lambda: (True, "b"),
                rollback_fn=rb2,
            )
        )
        self.mgr.remove("a")
        self.assertEqual(self.mgr.count(), 1)
        rb1.assert_not_called()

        self.mgr.remove("nonexistent")
        self.assertEqual(self.mgr.count(), 1)

        self.mgr.clear()
        self.assertEqual(self.mgr.count(), 0)
        rb2.assert_not_called()
        self.assertEqual(self.emitted, [1, 2, 1, 0])

    def test_rollback_one(self) -> None:
        order: list[str] = []
        self.mgr.stage(
            PendingChange(
                key="k1",
                label="K1",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (True, "ok"),
                rollback_fn=lambda: order.append("k1"),
            )
        )
        self.mgr.stage(
            PendingChange(
                key="k2",
                label="K2",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (True, "ok"),
                rollback_fn=lambda: (_ for _ in ()).throw(RuntimeError("boom")),
            )
        )

        self.mgr.rollback_one("k1")
        self.assertEqual(order, ["k1"])
        self.assertEqual([c.key for c in self.mgr.items()], ["k2"])

        # Safe even when rollback_fn raises
        self.mgr.rollback_one("k2")
        self.assertEqual(self.mgr.count(), 0)

        # Safe for missing key
        self.mgr.rollback_one("missing")
        self.assertEqual(self.emitted, [1, 2, 1, 0])

    def test_rollback_all_runs_in_reverse_order_safely(self) -> None:
        order: list[str] = []

        def fail_rb() -> None:
            order.append("second-boom")
            raise RuntimeError("rollback error")

        self.mgr.stage(
            PendingChange(
                key="first",
                label="First",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (True, ""),
                rollback_fn=lambda: order.append("first"),
            )
        )
        self.mgr.stage(
            PendingChange(
                key="second",
                label="Second",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (True, ""),
                rollback_fn=fail_rb,
            )
        )
        self.mgr.stage(
            PendingChange(
                key="third",
                label="Third",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (True, ""),
                rollback_fn=lambda: order.append("third"),
            )
        )
        self.mgr.stage(
            PendingChange(
                key="fourth",
                label="Fourth",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (True, ""),
                rollback_fn=None,
            )
        )

        self.mgr.rollback_all()
        self.assertEqual(order, ["third", "second-boom", "first"])
        self.assertEqual(self.mgr.count(), 0)
        self.assertEqual(self.emitted[-1], 0)

    def test_apply_all_success_and_restart_flags(self) -> None:
        order: list[str] = []
        self.mgr.stage(
            PendingChange(
                key="zapret_opt",
                label="Zapret",
                old_display="off",
                new_display="on",
                apply_fn=lambda: (order.append("zapret_opt") or True, "Zapret OK"),
                needs_zapret_restart=True,
                needs_vpn_restart=False,
            )
        )
        self.mgr.stage(
            PendingChange(
                key="vpn_opt",
                label="VPN",
                old_display="off",
                new_display="on",
                apply_fn=lambda: (order.append("vpn_opt") or True, "VPN OK"),
                needs_zapret_restart=False,
                needs_vpn_restart=True,
            )
        )

        ok, msgs, needs_z, needs_v = self.mgr.apply_all()
        self.assertTrue(ok)
        self.assertEqual(order, ["zapret_opt", "vpn_opt"])
        self.assertEqual(msgs, ["Zapret OK", "VPN OK"])
        self.assertTrue(needs_z)
        self.assertTrue(needs_v)
        self.assertEqual(self.mgr.count(), 0)
        self.assertEqual(self.emitted[-1], 0)

    def test_apply_all_empty(self) -> None:
        ok, msgs, needs_z, needs_v = self.mgr.apply_all()
        self.assertTrue(ok)
        self.assertEqual(msgs, [])
        self.assertFalse(needs_z)
        self.assertFalse(needs_v)

    def test_apply_all_partial_failure_keeps_failed_items(self) -> None:
        self.mgr.stage(
            PendingChange(
                key="good",
                label="Good",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (True, "good ok"),
                needs_zapret_restart=True,
                needs_vpn_restart=False,
            )
        )
        self.mgr.stage(
            PendingChange(
                key="bad",
                label="Bad",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (False, "bad fail"),
                needs_zapret_restart=False,
                needs_vpn_restart=True,
            )
        )
        self.mgr.stage(
            PendingChange(
                key="boom",
                label="Boom",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (_ for _ in ()).throw(ValueError("exception fail")),
                needs_zapret_restart=False,
                needs_vpn_restart=True,
            )
        )

        ok, msgs, needs_z, needs_v = self.mgr.apply_all()
        self.assertFalse(ok)
        self.assertEqual(msgs, ["good ok", "bad fail", "exception fail"])
        self.assertTrue(needs_z)
        self.assertFalse(needs_v)
        self.assertEqual([c.key for c in self.mgr.items()], ["bad", "boom"])
        self.assertEqual(self.emitted[-1], 2)


class TestPendingChangesUI(unittest.TestCase):
    def setUp(self) -> None:
        _get_app()
        self.mgr = PendingChangeManager()

    def test_bar_visibility_text_and_signals(self) -> None:
        bar = PendingChangesBar(self.mgr)
        apply_spy: list[bool] = []
        bar.apply_requested.connect(lambda: apply_spy.append(True))

        self.assertTrue(bar.isHidden())

        rb = mock.Mock()
        self.mgr.stage(
            PendingChange(
                key="k1",
                label="Параметр 1",
                old_display="старое",
                new_display="новое",
                apply_fn=lambda: (True, "ok"),
                rollback_fn=rb,
            )
        )
        self.assertFalse(bar.isHidden())
        self.assertEqual(bar.count_label.text(), "1 правка ждёт")

        self.mgr.stage(
            PendingChange(
                key="k2",
                label="Параметр 2",
                old_display="0",
                new_display="1",
                apply_fn=lambda: (True, "ok"),
            )
        )
        self.assertEqual(bar.count_label.text(), "2 правки ждут")

        bar.apply_btn.click()
        self.assertEqual(apply_spy, [True])

        bar.rollback_btn.click()
        self.assertEqual(self.mgr.count(), 0)
        self.assertTrue(bar.isHidden())
        rb.assert_called_once()

    def test_dialog_rendering_empty_and_populated(self) -> None:
        dlg = PendingChangesDialog(self.mgr)
        self.assertTrue(dlg.table.isHidden())
        self.assertFalse(dlg.empty_label.isHidden())
        self.assertFalse(dlg.rollback_all_btn.isEnabled())
        self.assertFalse(dlg.apply_all_btn.isEnabled())

        rb1 = mock.Mock()
        rb2 = mock.Mock()
        self.mgr.stage(
            PendingChange(
                key="mode",
                label="Стратегия",
                old_display="general",
                new_display="alt3",
                apply_fn=lambda: (True, "ok"),
                rollback_fn=rb1,
            )
        )
        self.mgr.stage(
            PendingChange(
                key="dns",
                label="DNS",
                old_display="auto",
                new_display="1.1.1.1",
                apply_fn=lambda: (True, "ok"),
                rollback_fn=rb2,
            )
        )

        self.assertFalse(dlg.table.isHidden())
        self.assertTrue(dlg.empty_label.isHidden())
        self.assertTrue(dlg.rollback_all_btn.isEnabled())
        self.assertTrue(dlg.apply_all_btn.isEnabled())
        self.assertEqual(dlg.table.rowCount(), 2)
        self.assertEqual(dlg.table.item(0, 0).text(), "Стратегия")
        self.assertEqual(dlg.table.item(0, 1).text(), "general")
        self.assertEqual(dlg.table.item(0, 2).text(), "alt3")

        # Click per-row rollback button for row 0
        cell = dlg.table.cellWidget(0, 3)
        self.assertIsNotNone(cell)
        row_btn = cell.findChild(QPushButton)
        self.assertIsNotNone(row_btn)
        row_btn.click()

        rb1.assert_called_once()
        self.assertEqual(dlg.table.rowCount(), 1)
        self.assertEqual(dlg.table.item(0, 0).text(), "DNS")

        # Verify apply_requested signal and on_apply callback
        applied: list[str] = []
        dlg2 = PendingChangesDialog(self.mgr, on_apply=lambda: applied.append("cb"))
        dlg2.apply_requested.connect(lambda: applied.append("sig"))
        dlg2.apply_all_btn.click()
        self.assertEqual(applied, ["sig", "cb"])

        # Rollback remaining via dialog button
        dlg.rollback_all_btn.click()
        rb2.assert_called_once()
        self.assertEqual(self.mgr.count(), 0)
        self.assertTrue(dlg.table.isHidden())
        self.assertFalse(dlg.empty_label.isHidden())
        dlg.close()

    def test_bar_open_details_forwards_apply_signal(self) -> None:
        bar = PendingChangesBar(self.mgr)
        apply_spy: list[bool] = []
        bar.apply_requested.connect(lambda: apply_spy.append(True))

        self.mgr.stage(
            PendingChange(
                key="k",
                label="K",
                old_display="a",
                new_display="b",
                apply_fn=lambda: (True, "ok"),
            )
        )

        def fake_exec(dlg_self: PendingChangesDialog) -> int:
            dlg_self.apply_requested.emit()
            return 1

        with mock.patch.object(PendingChangesDialog, "exec", fake_exec):
            result = bar.open_details()

        self.assertEqual(result, 1)
        self.assertEqual(apply_spy, [True])


if __name__ == "__main__":
    unittest.main()
