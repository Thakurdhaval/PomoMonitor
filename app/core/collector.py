import time
import subprocess
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional
import psutil
from PySide6.QtCore import QThread, Signal

from app.core.database import Database
from app.constants import DB_BATCH_SIZE

logger = logging.getLogger("PomoMonitor.Collector")

class MetricsCollectorWorker(QThread):
    """
    Background worker thread for continuous metrics collection.
    Ensures the GUI never freezes. Collects hardware, CPU, memory, storage,
    battery, network, and process information.
    """
    # Signal emitted when a new fresh metrics snapshot is ready
    metrics_updated = Signal(dict)
    # Signal emitted for process list snapshot (updated less frequently to save CPU)
    processes_updated = Signal(list)
    # Signal emitted when background error occurs
    error_occurred = Signal(str)

    def __init__(self, db: Database, sample_interval_sec: float = 2.0):
        super().__init__()
        self.db = db
        self.sample_interval_sec = max(1.0, float(sample_interval_sec))
        self._is_running = True
        self._batch: List[Dict[str, Any]] = []

        # Previous counters for rate calculations
        self._prev_net_io = None
        self._prev_net_time = None
        self._prev_disk_io = None
        self._prev_disk_time = None

        # Process update cycle counter
        self._proc_counter = 0

    def set_sample_interval(self, interval_sec: float):
        self.sample_interval_sec = max(1.0, float(interval_sec))

    def stop(self):
        self._is_running = False

    def run(self):
        logger.info("Metrics collector thread started.")
        # Prime psutil cpu_percent (first call always returns 0.0)
        psutil.cpu_percent(interval=None)

        while self._is_running:
            try:
                start_t = time.time()
                metrics = self.collect_system_metrics()

                # Add to DB batch
                self._batch.append(metrics)
                if len(self._batch) >= DB_BATCH_SIZE:
                    self.db.insert_metrics_batch(self._batch)
                    self._batch.clear()

                # Emit to UI
                self.metrics_updated.emit(metrics)

                # Collect processes every 2 cycles to reduce overhead
                self._proc_counter += 1
                if self._proc_counter % 2 == 0:
                    procs = self.collect_top_processes()
                    self.processes_updated.emit(procs)

                # Precise sleep accounting for execution time
                elapsed = time.time() - start_t
                sleep_time = max(0.1, self.sample_interval_sec - elapsed)

                # Segmented sleep so thread terminates promptly when stop() is called
                steps = int(sleep_time / 0.1)
                for _ in range(steps):
                    if not self._is_running:
                        break
                    time.sleep(0.1)

            except Exception as e:
                logger.error(f"Error in metrics collection cycle: {e}")
                self.error_occurred.emit(str(e))
                time.sleep(1.0)

        # Flush any remaining items in batch before exiting
        if self._batch:
            self.db.insert_metrics_batch(self._batch)
            self._batch.clear()
        logger.info("Metrics collector thread stopped.")

    def collect_system_metrics(self) -> Dict[str, Any]:
        now = datetime.now()
        timestamp_str = now.isoformat()

        # 1. CPU
        cpu_overall = psutil.cpu_percent(interval=None)
        cpu_per_core = psutil.cpu_percent(interval=None, percpu=True)
        cpu_freq = psutil.cpu_freq()
        cpu_freq_current = cpu_freq.current if cpu_freq else 0.0
        cpu_freq_max = cpu_freq.max if cpu_freq else 0.0
        cpu_count_logical = psutil.cpu_count(logical=True) or 1
        cpu_count_physical = psutil.cpu_count(logical=False) or 1

        # 2. Memory
        mem = psutil.virtual_memory()
        mem_total_gb = mem.total / (1024 ** 3)
        mem_available_gb = mem.available / (1024 ** 3)
        mem_used_gb = mem.used / (1024 ** 3)
        mem_percent = mem.percent

        swap_percent = 0.0
        try:
            swap = psutil.swap_memory()
            swap_percent = swap.percent
        except Exception as e:
            # On some Windows configurations, PDH performance counters may be disabled
            logger.debug(f"PDH swap memory counter unavailable: {e}")
            swap_percent = 0.0

        # 3. Disk I/O & Storage
        now_time = time.time()
        disk_read_sec = 0.0
        disk_write_sec = 0.0
        try:
            disk_io = psutil.disk_io_counters()
            if disk_io and self._prev_disk_io and self._prev_disk_time:
                dt = max(0.001, now_time - self._prev_disk_time)
                disk_read_sec = max(0.0, (disk_io.read_bytes - self._prev_disk_io.read_bytes) / dt)
                disk_write_sec = max(0.0, (disk_io.write_bytes - self._prev_disk_io.write_bytes) / dt)
            self._prev_disk_io = disk_io
            self._prev_disk_time = now_time
        except Exception:
            pass

        # Disks partitions
        partitions_info = []
        overall_disk_percent = 0.0
        try:
            partitions = psutil.disk_partitions(all=False)
            total_disk_bytes = 0
            used_disk_bytes = 0
            for p in partitions:
                try:
                    usage = psutil.disk_usage(p.mountpoint)
                    partitions_info.append({
                        "device": p.device,
                        "mountpoint": p.mountpoint,
                        "fstype": p.fstype,
                        "total_gb": round(usage.total / (1024 ** 3), 2),
                        "used_gb": round(usage.used / (1024 ** 3), 2),
                        "free_gb": round(usage.free / (1024 ** 3), 2),
                        "percent": usage.percent
                    })
                    total_disk_bytes += usage.total
                    used_disk_bytes += usage.used
                except (PermissionError, OSError):
                    continue
            if total_disk_bytes > 0:
                overall_disk_percent = round((used_disk_bytes / total_disk_bytes) * 100, 1)
        except Exception:
            pass

        # 4. Network
        net_sent_sec = 0.0
        net_recv_sec = 0.0
        try:
            net_io = psutil.net_io_counters()
            if net_io and self._prev_net_io and self._prev_net_time:
                dt = max(0.001, now_time - self._prev_net_time)
                net_sent_sec = max(0.0, (net_io.bytes_sent - self._prev_net_io.bytes_sent) / dt)
                net_recv_sec = max(0.0, (net_io.bytes_recv - self._prev_net_io.bytes_recv) / dt)
            self._prev_net_io = net_io
            self._prev_net_time = now_time
        except Exception:
            pass

        # Network interfaces summary (read-only, no packet inspection)
        net_adapters = {}
        try:
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
            for nic_name, nic_stats in stats.items():
                ips = [a.address for a in addrs.get(nic_name, []) if a.family.name == 'AF_INET']
                net_adapters[nic_name] = {
                    "isup": nic_stats.isup,
                    "speed": nic_stats.speed,
                    "ip": ips[0] if ips else "N/A"
                }
        except Exception:
            pass

        # 5. Battery
        battery_percent = 0.0
        battery_plugged = True
        battery_secs_left = -1
        try:
            battery = psutil.sensors_battery()
            if battery:
                battery_percent = battery.percent
                battery_plugged = bool(battery.power_plugged)
                battery_secs_left = battery.secsleft if battery.secsleft > 0 else -1
            else:
                battery_percent = 100.0
                battery_plugged = True
        except Exception:
            battery_percent = 100.0

        # 6. Uptime
        boot_time = psutil.boot_time()
        uptime_seconds = int(time.time() - boot_time)

        # 7. GPU (WMI / PowerShell or Graceful Fallback)
        gpu_info = self.get_gpu_info()

        # 8. Temperatures (Graceful fallback if sensor unsupported)
        temps = self.get_temperatures()

        return {
            "timestamp": timestamp_str,
            "cpu_percent": round(cpu_overall, 1),
            "cpu_per_core": [round(c, 1) for c in cpu_per_core],
            "cpu_freq_current": round(cpu_freq_current, 1),
            "cpu_freq_max": round(cpu_freq_max, 1),
            "cpu_count_logical": cpu_count_logical,
            "cpu_count_physical": cpu_count_physical,
            "memory_percent": round(mem_percent, 1),
            "memory_total_gb": round(mem_total_gb, 2),
            "memory_used_gb": round(mem_used_gb, 2),
            "memory_available_gb": round(mem_available_gb, 2),
            "swap_percent": round(swap_percent, 1),
            "disk_percent": round(overall_disk_percent, 1),
            "disk_partitions": partitions_info,
            "disk_read_bytes_sec": round(disk_read_sec, 1),
            "disk_write_bytes_sec": round(disk_write_sec, 1),
            "net_bytes_sent_sec": round(net_sent_sec, 1),
            "net_bytes_recv_sec": round(net_recv_sec, 1),
            "net_adapters": net_adapters,
            "battery_percent": round(battery_percent, 1),
            "battery_power_plugged": 1 if battery_plugged else 0,
            "battery_secs_left": battery_secs_left,
            "uptime_seconds": uptime_seconds,
            "gpu": gpu_info,
            "temperatures": temps
        }

    def get_gpu_info(self) -> Dict[str, Any]:
        """Reads GPU info via Windows WMI/WMIC query safely, returns fallback if unavailable."""
        try:
            cmd = "powershell -NoProfile -Command \"Get-CimInstance Win32_VideoController | Select-Object -Property Name, AdapterRAM, DriverVersion | ConvertTo-Json\""
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=3, shell=True)
            if res.returncode == 0 and res.stdout.strip():
                import json
                data = json.loads(res.stdout)
                if isinstance(data, list) and len(data) > 0:
                    data = data[0]
                if isinstance(data, dict):
                    name = data.get("Name", "Standard GPU")
                    ram_bytes = data.get("AdapterRAM", 0) or 0
                    ram_mb = round(ram_bytes / (1024 * 1024), 0)
                    driver = data.get("DriverVersion", "N/A")
                    return {
                        "available": True,
                        "name": name,
                        "vram_mb": ram_mb,
                        "driver": driver
                    }
        except Exception:
            pass

        return {
            "available": False,
            "name": "Windows Display Adapter",
            "vram_mb": 0,
            "driver": "N/A"
        }

    def get_temperatures(self) -> Dict[str, Any]:
        """Psutil temperature reading on Windows is often restricted without kernel driver."""
        try:
            if hasattr(psutil, "sensors_temperatures"):
                temps = psutil.sensors_temperatures()
                if temps:
                    res = {}
                    for name, entries in temps.items():
                        res[name] = [entry.current for entry in entries if hasattr(entry, 'current')]
                    return {"supported": True, "values": res}
        except Exception:
            pass
        return {"supported": False, "message": "Temperature sensors require vendor ACPI kernel drivers"}

    def collect_top_processes(self, limit: int = 40) -> List[Dict[str, Any]]:
        """
        Safely inspects processes. Never labels malicious based on name.
        Respects Windows access limitations gracefully.
        """
        procs = []
        for p in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent', 'exe', 'create_time', 'status']):
            try:
                info = p.info
                # Handle None values gracefully
                pid = info.get('pid') or 0
                name = info.get('name') or "Unknown"
                cpu = info.get('cpu_percent') or 0.0
                mem = info.get('memory_percent') or 0.0
                exe = info.get('exe') or ""
                username = info.get('username') or ""
                status = info.get('status') or "running"

                procs.append({
                    "pid": pid,
                    "name": name,
                    "cpu_percent": round(cpu, 1),
                    "memory_percent": round(mem, 1),
                    "exe": exe,
                    "username": username,
                    "status": status,
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        # Sort by CPU usage descending
        procs.sort(key=lambda x: (x['cpu_percent'], x['memory_percent']), reverse=True)
        return procs[:limit]
