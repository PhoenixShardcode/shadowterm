"""Unit tests for the NetWatch network monitoring module."""
from __future__ import annotations

from shadowterm.modules.netwatch import (
    InterfaceMetrics,
    NetWatchMonitor,
    compute_throughput_bps,
    format_bytes,
    format_netwatch_detail_report,
    format_netwatch_summary_panel,
    format_rate,
    select_primary_interface,
)


def test_format_bytes_and_rate() -> None:
    assert format_bytes(0) == "0 B"
    assert format_bytes(512) == "512 B"
    assert format_bytes(2048) == "2.0 KB"
    assert format_bytes(5 * 1024 * 1024) == "5.0 MB"
    assert format_bytes(-1) == "unavailable"
    assert format_rate(None) == "--"
    assert format_rate(1024.0) == "1.0 KB/s"


def test_compute_throughput_bps() -> None:
    assert compute_throughput_bps(None, 1000, 1.0) is None
    assert compute_throughput_bps(1000, 3000, 2.0) == 1000.0
    # Counter reset returns 0.0 instead of negative rate
    assert compute_throughput_bps(5000, 1000, 1.0) == 0.0


def test_select_primary_interface_prefers_active_non_loopback() -> None:
    lo = InterfaceMetrics("lo", "unknown", "127.0.0.1", 65536, True, 1000, 10, 0, 1000, 10, 0, None, None)
    eth0 = InterfaceMetrics("eth0", "down", None, 1500, False, 0, 0, 0, 0, 0, 0, None, None)
    wlan0 = InterfaceMetrics("wlan0", "up", "192.168.1.42", 1500, False, 5000, 20, 0, 2000, 15, 0, None, None)

    chosen = select_primary_interface([lo, eth0, wlan0])
    assert chosen is not None and chosen.name == "wlan0"
    assert select_primary_interface([lo, eth0, wlan0], preferred="lo").name == "lo"
    assert select_primary_interface([lo, eth0, wlan0], preferred="nonexistent") is None


def test_netwatch_monitor_collects_and_enforces_allowlist() -> None:
    monitor = NetWatchMonitor()
    snap1 = monitor.collect()
    assert snap1.enabled is True
    assert len(snap1.interfaces) >= 1
    assert snap1.selected is not None

    snap2 = monitor.collect()
    assert snap2.selected is not None
    assert snap2.selected.rx_rate_bps is not None

    panel_txt = format_netwatch_summary_panel(snap2)
    assert "Interface:" in panel_txt and "RX:" in panel_txt and "TX:" in panel_txt

    detail_txt = format_netwatch_detail_report(snap2)
    assert "AUTHORISED INTERFACES" in detail_txt

    restricted = NetWatchMonitor(allowed_interfaces=("nonexistent_iface99",))
    restricted_snap = restricted.collect()
    assert restricted_snap.interfaces == []
    assert restricted_snap.selected is None


def test_netwatch_disabled_state() -> None:
    monitor = NetWatchMonitor(enabled=False)
    snap = monitor.collect()
    assert snap.enabled is False
    assert "Disabled" in format_netwatch_summary_panel(snap)
