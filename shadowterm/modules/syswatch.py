"""SysWatch: Linux system monitoring module for ShadowTerm."""
from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path

from shadowterm.corelib import (
    CoreLibrary,
    CpuTimesSample,
    DiskInfoSample,
    MemInfoSample,
    load_core,
)

log = logging.getLogger("shadowterm.modules.syswatch")


@dataclass(frozen=True)
class ProcessEntry:
    pid: int
    name: str
    state: str
    cpu_seconds: float
    rss_mb: float


@dataclass(frozen=True)
class SystemSnapshot:
    cpu_percent: float | None
    mem_used_gb: float | None
    mem_total_gb: float | None
    mem_percent: float | None
    temp_celsius: float | None
    disk_used_gb: float | None
    disk_total_gb: float | None
    disk_percent: float | None
    uptime_seconds: float | None
    load_avg: tuple[float, float, float] | None
    processes: list[ProcessEntry]
    source: str


def compute_cpu_percent(
    prev: CpuTimesSample | None, curr: CpuTimesSample | None
) -> float | None:
    """Compute CPU utilization percentage between two /proc/stat samples."""
    if prev is None or curr is None:
        return None
    total_delta = curr.total - prev.total
    idle_delta = curr.idle_total - prev.idle_total
    if total_delta <= 0:
        return 0.0
    busy = max(0, total_delta - max(0, idle_delta))
    return round(min(100.0, (busy / total_delta) * 100.0), 1)


def format_uptime(seconds: float | None) -> str:
    """Format uptime seconds into a concise human-readable duration."""
    if seconds is None or seconds < 0:
        return "unavailable"
    days, rem = divmod(int(seconds), 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    return f"{days}d {hours}h {minutes}m"


def _py_read_cpu_times(proc_stat: Path = Path("/proc/stat")) -> CpuTimesSample | None:
    try:
        first_line = proc_stat.read_text(encoding="utf-8").splitlines()[0]
    except (OSError, IndexError):
        return None
    if not first_line.startswith("cpu "):
        return None
    parts = first_line.split()[1:]
    if len(parts) < 4:
        return None
    vals = [int(p) for p in parts[:8]] + [0] * max(0, 8 - len(parts))
    return CpuTimesSample(*vals[:8])


def _py_read_mem_info(proc_meminfo: Path = Path("/proc/meminfo")) -> MemInfoSample | None:
    try:
        lines = proc_meminfo.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    values: dict[str, int] = {}
    for line in lines:
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        tokens = rest.strip().split()
        if tokens and tokens[0].isdigit():
            values[key] = int(tokens[0])
    if "MemTotal" not in values:
        return None
    avail = values.get(
        "MemAvailable",
        values.get("MemFree", 0) + values.get("Buffers", 0) + values.get("Cached", 0),
    )
    return MemInfoSample(total_kb=values["MemTotal"], available_kb=avail)


def _py_read_disk_info(path: str = "/") -> DiskInfoSample | None:
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    bsize = st.f_frsize or st.f_bsize
    return DiskInfoSample(
        total_bytes=st.f_blocks * bsize,
        free_bytes=st.f_bfree * bsize,
        available_bytes=st.f_bavail * bsize,
    )


def _py_read_uptime(proc_uptime: Path = Path("/proc/uptime")) -> float | None:
    try:
        token = proc_uptime.read_text(encoding="utf-8").split()[0]
        return float(token)
    except (OSError, IndexError, ValueError):
        return None


def _py_read_temp(thermal_root: Path = Path("/sys/class/thermal")) -> float | None:
    if not thermal_root.is_dir():
        return None
    candidates = [thermal_root / "thermal_zone0" / "temp"]
    candidates.extend(sorted(thermal_root.glob("thermal_zone*/temp")))
    seen: set[Path] = set()
    for temp_file in candidates:
        if temp_file in seen or not temp_file.is_file():
            continue
        seen.add(temp_file)
        try:
            raw = int(temp_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            continue
        celsius = raw / 1000.0 if abs(raw) > 1000 else float(raw)
        if -50.0 <= celsius <= 150.0:
            return celsius
    return None


def read_top_processes(limit: int = 8, proc_root: Path = Path("/proc")) -> list[ProcessEntry]:
    """Enumerate top processes by cumulative CPU time using /proc/[pid]/stat."""
    if not proc_root.is_dir():
        return []
    clk_tck = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    page_size = os.sysconf("SC_PAGESIZE") if hasattr(os, "sysconf") else 4096
    entries: list[ProcessEntry] = []

    for child in proc_root.iterdir():
        if not child.name.isdigit():
            continue
        pid = int(child.name)
        try:
            stat_line = (child / "stat").read_text(encoding="utf-8", errors="replace")
            lparen = stat_line.find("(")
            rparen = stat_line.rfind(")")
            if lparen == -1 or rparen == -1 or rparen <= lparen:
                continue
            name = stat_line[lparen + 1 : rparen]
            fields = stat_line[rparen + 2 :].split()
            if len(fields) < 22:
                continue
            state = fields[0]
            utime = int(fields[11])
            stime = int(fields[12])
            rss_pages = int(fields[21])
            cpu_seconds = round((utime + stime) / clk_tck, 2)
            rss_mb = round((rss_pages * page_size) / (1024 * 1024), 1)
            entries.append(
                ProcessEntry(
                    pid=pid,
                    name=name,
                    state=state,
                    cpu_seconds=cpu_seconds,
                    rss_mb=rss_mb,
                )
            )
        except (OSError, ValueError):
            continue

    entries.sort(key=lambda p: p.cpu_seconds, reverse=True)
    return entries[: max(1, limit)]


class SysWatchMonitor:
    """Stateful Linux system monitor using the C core with Python fallbacks."""

    def __init__(
        self,
        core: CoreLibrary | None = None,
        disk_path: str = "/",
    ) -> None:
        self._core = core if core is not None else load_core()
        self.disk_path = disk_path
        self._last_cpu: CpuTimesSample | None = None

    def _read_cpu_sample(self) -> CpuTimesSample | None:
        if self._core is not None:
            try:
                return self._core.cpu_times()
            except OSError as exc:
                log.debug("C core cpu_times failed, falling back: %s", exc)
        return _py_read_cpu_times()

    def _read_mem_sample(self) -> MemInfoSample | None:
        if self._core is not None:
            try:
                return self._core.mem_info()
            except OSError as exc:
                log.debug("C core mem_info failed, falling back: %s", exc)
        return _py_read_mem_info()

    def _read_disk_sample(self) -> DiskInfoSample | None:
        if self._core is not None:
            try:
                return self._core.disk_info(self.disk_path)
            except OSError as exc:
                log.debug("C core disk_info failed, falling back: %s", exc)
        return _py_read_disk_info(self.disk_path)

    def _read_uptime(self) -> float | None:
        if self._core is not None:
            try:
                return self._core.uptime_seconds()
            except OSError as exc:
                log.debug("C core uptime_seconds failed, falling back: %s", exc)
        return _py_read_uptime()

    def _read_temp(self) -> float | None:
        if self._core is not None:
            try:
                return self._core.cpu_temp_celsius()
            except OSError:
                return None
        return _py_read_temp()

    def collect(
        self,
        process_limit: int = 8,
        prime_delay: float = 0.0,
    ) -> SystemSnapshot:
        """Collect a complete system snapshot.

        If no previous CPU sample exists and prime_delay > 0 (e.g., single-shot CLI
        invocation), takes two samples separated by prime_delay seconds so CPU % is
        immediately populated.
        """
        if self._last_cpu is None and prime_delay > 0:
            self._last_cpu = self._read_cpu_sample()
            time.sleep(prime_delay)

        curr_cpu = self._read_cpu_sample()
        cpu_pct = compute_cpu_percent(self._last_cpu, curr_cpu)
        if curr_cpu is not None:
            self._last_cpu = curr_cpu

        mem = self._read_mem_sample()
        mem_used_gb: float | None = None
        mem_total_gb: float | None = None
        mem_pct: float | None = None
        if mem is not None and mem.total_kb > 0:
            used_kb = max(0, mem.total_kb - mem.available_kb)
            mem_total_gb = round(mem.total_kb / (1024 * 1024), 2)
            mem_used_gb = round(used_kb / (1024 * 1024), 2)
            mem_pct = round((used_kb / mem.total_kb) * 100.0, 1)

        disk = self._read_disk_sample()
        disk_used_gb: float | None = None
        disk_total_gb: float | None = None
        disk_pct: float | None = None
        if disk is not None and disk.total_bytes > 0:
            used_bytes = max(0, disk.total_bytes - disk.free_bytes)
            disk_total_gb = round(disk.total_bytes / (1024**3), 1)
            disk_used_gb = round(used_bytes / (1024**3), 1)
            disk_pct = round((used_bytes / disk.total_bytes) * 100.0, 1)

        try:
            load_avg: tuple[float, float, float] | None = os.getloadavg()
        except (AttributeError, OSError):
            load_avg = None

        source = f"C core {self._core.version}" if self._core is not None else "Python /proc fallback"

        return SystemSnapshot(
            cpu_percent=cpu_pct,
            mem_used_gb=mem_used_gb,
            mem_total_gb=mem_total_gb,
            mem_percent=mem_pct,
            temp_celsius=self._read_temp(),
            disk_used_gb=disk_used_gb,
            disk_total_gb=disk_total_gb,
            disk_percent=disk_pct,
            uptime_seconds=self._read_uptime(),
            load_avg=load_avg,
            processes=read_top_processes(limit=process_limit),
            source=source,
        )


def format_summary_panel(snap: SystemSnapshot) -> str:
    """Render compact 4-line telemetry for the top-left LINUX WATCH [1] panel."""
    cpu_str = f"{snap.cpu_percent:.1f}%" if snap.cpu_percent is not None else "[dim]sampling...[/]"
    if snap.mem_used_gb is not None and snap.mem_total_gb is not None:
        ram_str = f"{snap.mem_used_gb:.2f} / {snap.mem_total_gb:.2f} GB ({snap.mem_percent:.0f}%)"
    else:
        ram_str = "[dim]unavailable[/]"
    temp_str = f"{snap.temp_celsius:.1f} C" if snap.temp_celsius is not None else "[dim]unavailable[/]"
    if snap.disk_percent is not None and snap.disk_used_gb is not None and snap.disk_total_gb is not None:
        disk_str = f"{snap.disk_percent:.0f}% ({snap.disk_used_gb:.1f}/{snap.disk_total_gb:.1f} GB)"
    else:
        disk_str = "[dim]unavailable[/]"

    return (
        f"CPU:  {cpu_str}\n"
        f"RAM:  {ram_str}\n"
        f"TEMP: {temp_str}\n"
        f"DISK: {disk_str}"
    )


def format_detail_report(snap: SystemSnapshot, plain: bool = False) -> str:
    """Render full SysWatch report for CLI output or the ACTIVE VIEW panel."""
    cpu_str = f"{snap.cpu_percent:.1f}%" if snap.cpu_percent is not None else "unavailable"
    if snap.mem_used_gb is not None and snap.mem_total_gb is not None:
        ram_str = f"{snap.mem_used_gb:.2f} / {snap.mem_total_gb:.2f} GB ({snap.mem_percent:.1f}%)"
    else:
        ram_str = "unavailable"
    temp_str = f"{snap.temp_celsius:.1f} C" if snap.temp_celsius is not None else "unavailable (no thermal sensor)"
    if snap.disk_used_gb is not None and snap.disk_total_gb is not None:
        disk_str = f"{snap.disk_used_gb:.1f} / {snap.disk_total_gb:.1f} GB ({snap.disk_percent:.1f}%)"
    else:
        disk_str = "unavailable"
    load_str = (
        f"{snap.load_avg[0]:.2f}, {snap.load_avg[1]:.2f}, {snap.load_avg[2]:.2f}"
        if snap.load_avg is not None
        else "unavailable"
    )

    lines = [
        f"Backend : {snap.source}",
        f"Uptime  : {format_uptime(snap.uptime_seconds)}   |   Load (1/5/15m): {load_str}",
        f"CPU     : {cpu_str}",
        f"Memory  : {ram_str}",
        f"Temp    : {temp_str}",
        f"Disk (/): {disk_str}",
        "",
        "TOP PROCESSES (by cumulative CPU time)",
        f"{'PID':>7}  {'STATE':<5}  {'CPU(s)':>8}  {'RSS(MB)':>8}  COMMAND",
    ]
    if not snap.processes:
        lines.append("  (no readable process entries in /proc)")
    else:
        for proc in snap.processes:
            lines.append(
                f"{proc.pid:>7}  {proc.state:<5}  {proc.cpu_seconds:>8.2f}  {proc.rss_mb:>8.1f}  {proc.name}"
            )
    return "\n".join(lines)
