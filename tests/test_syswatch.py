"""Unit tests for the SysWatch Linux system monitoring module."""
from __future__ import annotations

from shadowterm.corelib import CpuTimesSample
from shadowterm.modules.syswatch import (
    SysWatchMonitor,
    compute_cpu_percent,
    format_detail_report,
    format_summary_panel,
    format_uptime,
    read_top_processes,
)


def test_compute_cpu_percent_calculates_delta() -> None:
    s1 = CpuTimesSample(user=100, nice=0, system=50, idle=850, iowait=0, irq=0, softirq=0, steal=0)
    s2 = CpuTimesSample(user=130, nice=0, system=70, idle=900, iowait=0, irq=0, softirq=0, steal=0)
    # Total delta = 100, busy delta = 50 -> 50.0%
    assert compute_cpu_percent(s1, s2) == 50.0
    assert compute_cpu_percent(None, s2) is None
    assert compute_cpu_percent(s2, s2) == 0.0


def test_format_uptime() -> None:
    assert format_uptime(90061) == "1d 1h 1m"
    assert format_uptime(None) == "unavailable"
    assert format_uptime(-5) == "unavailable"


def test_syswatch_monitor_collects_valid_snapshot() -> None:
    monitor = SysWatchMonitor()
    first = monitor.collect(process_limit=5)
    assert first.cpu_percent is None
    assert first.mem_total_gb is not None and first.mem_total_gb > 0
    assert first.disk_total_gb is not None and first.disk_total_gb > 0
    assert first.uptime_seconds is not None and first.uptime_seconds > 0

    second = monitor.collect(process_limit=5)
    assert second.cpu_percent is not None
    assert 0.0 <= second.cpu_percent <= 100.0

    summary = format_summary_panel(second)
    assert "CPU:" in summary and "RAM:" in summary and "TEMP:" in summary and "DISK:" in summary

    report = format_detail_report(second, plain=True)
    assert "TOP PROCESSES" in report
    assert "Memory  :" in report


def test_read_top_processes_returns_sorted_entries() -> None:
    procs = read_top_processes(limit=5)
    assert len(procs) >= 1
    cpu_times = [p.cpu_seconds for p in procs]
    assert cpu_times == sorted(cpu_times, reverse=True)
