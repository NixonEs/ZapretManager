from __future__ import annotations

from dataclasses import dataclass, field

from . import backend

WINDIVERT_SERVICES = ("WinDivert", "WinDivert14")


@dataclass
class WinDivertHealth:
    state: str
    stuck_stop_pending: bool
    drivers: dict[str, str] = field(default_factory=dict)
    detail: str = ""
    advice: str = ""


def check_windivert_health() -> WinDivertHealth:
    """Query WinDivert and WinDivert14 service states and detect STOP_PENDING hangs."""
    drivers: dict[str, str] = {}
    for drv in WINDIVERT_SERVICES:
        drivers[drv] = backend.query_service_state(drv)

    stuck = [name for name, st in drivers.items() if st == "STOP_PENDING"]
    stuck_stop_pending = bool(stuck)

    states = list(drivers.values())
    if stuck_stop_pending:
        overall = "STOP_PENDING"
    elif "RUNNING" in states:
        overall = "RUNNING"
    elif "START_PENDING" in states:
        overall = "START_PENDING"
    elif "STOPPED" in states:
        overall = "STOPPED"
    elif all(st == "NOT_INSTALLED" for st in states):
        overall = "NOT_INSTALLED"
    else:
        overall = next((st for st in states if st != "NOT_INSTALLED"), "UNKNOWN")

    summary_parts = ", ".join(f"{name}: {st}" for name, st in drivers.items())
    if stuck_stop_pending:
        names = ", ".join(stuck)
        detail = (
            f"Драйвер {names} завис в состоянии STOP_PENDING "
            f"({summary_parts})."
        )
        advice = (
            "Перезагрузите ПК, чтобы ядро Windows освободило драйвер WinDivert. "
            "При обычной паузе или перезапуске не выгружайте драйвер принудительно."
        )
    else:
        detail = summary_parts
        advice = ""

    return WinDivertHealth(
        state=overall,
        stuck_stop_pending=stuck_stop_pending,
        drivers=drivers,
        detail=detail,
        advice=advice,
    )


def is_soft_stop_safe() -> bool:
    """Return True when WinDivert is not stuck in STOP_PENDING."""
    return not check_windivert_health().stuck_stop_pending


def describe_soft_stop_policy() -> str:
    """Return a concise Russian description of the soft-stop WinDivert policy."""
    return (
        "При обычной остановке или паузе драйвер WinDivert остаётся резидентным в ядре Windows, "
        "чтобы избежать зависаний в STOP_PENDING и ускорить повторный запуск; "
        "выгрузка выполняется только при полном удалении службы."
    )
