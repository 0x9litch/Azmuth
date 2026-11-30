#!/usr/bin/env python3
"""
Linux Admin Toolkit - metrics agent.

Collects CPU / RAM / disk / network / processes / TCP connections with psutil and
POSTs them to the backend every few seconds.

    pip install psutil
    python3 agent.py --url http://YOUR_BACKEND:5000 --key ak_xxxxx

Run as a normal user. Without root, some processes/connections have no PID info (that is fine).
"""
import argparse
import json
import platform
import socket
import sys
import time
import urllib.error
import urllib.request

try:
    import psutil
except ImportError:
    sys.exit("psutil is required:  pip install psutil")

ACTIVE_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "vfat", "ntfs", "f2fs"}


def collect_disks():
    out, seen = [], set()
    for part in psutil.disk_partitions(all=False):
        if part.fstype.lower() not in ACTIVE_FS or part.device in seen:
            continue
        seen.add(part.device)
        try:
            u = psutil.disk_usage(part.mountpoint)
        except Exception:  # PermissionError, OSError, or SystemError on old psutil builds
            continue
        out.append({"mount": part.mountpoint, "total": u.total, "used": u.used, "percent": u.percent})
    return out


def collect_processes(limit, cores=1):
    rows = []
    for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_info", "status"]):
        i = p.info
        if i["pid"] == 0:  # Windows "System Idle Process" - not a real process
            continue
        mem = i["memory_info"].rss if i.get("memory_info") else 0
        # psutil reports per-core %, so divide by cores to get a Task-Manager style 0-100 value
        cpu = min(100.0, (i.get("cpu_percent") or 0.0) / max(cores, 1))
        rows.append({
            "pid": i["pid"], "name": i.get("name") or "?", "user": i.get("username"),
            "cpu": cpu, "mem": mem, "status": i.get("status"),
        })
    # keep the heaviest ones (by CPU, then memory) so the payload stays small
    rows.sort(key=lambda r: (r["cpu"], r["mem"]), reverse=True)
    return rows[:limit]


def collect_connections(limit, names):
    out = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:  # AccessDenied / PermissionError / old-psutil quirks: skip connections, keep running
        return out
    for c in conns:
        if c.type != socket.SOCK_STREAM or not c.laddr:
            continue
        pid = c.pid
        if pid is not None and pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()
            except psutil.Error:
                names[pid] = None
        out.append({
            "localAddr": c.laddr.ip, "localPort": c.laddr.port,
            "remoteAddr": c.raddr.ip if c.raddr else None,
            "remotePort": c.raddr.port if c.raddr else None,
            "state": c.status, "pid": pid, "process": names.get(pid) if pid is not None else None,
        })
        if len(out) >= limit:
            break
    return out


def post(url, key, payload):
    req = urllib.request.Request(
        url.rstrip("/") + "/api/ingest",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "X-Agent-Key": key},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status


class Collector:
    """Reusable collector: create once, call snapshot() every few seconds.

    Any Python TUI can do:
        from agent import Collector, post
        c = Collector()
        payload = c.snapshot()          # dict, exactly the JSON the API expects
        post("http://host:5000", "ak_...", payload)   # optional: also feed the web dashboard
    """

    def __init__(self, max_processes=150, max_connections=500):
        self.max_processes = max_processes
        self.max_connections = max_connections
        self.hostname = socket.gethostname()
        self.os_name = f"{platform.system()} {platform.release()}"
        self.cores = psutil.cpu_count(logical=True) or 1
        self._names = {}
        psutil.cpu_percent(None)  # prime counters
        for p in psutil.process_iter():
            try:
                p.cpu_percent(None)
            except psutil.Error:
                pass
        self._prev_net, self._prev_t = psutil.net_io_counters(), time.time()

    def snapshot(self):
        now = time.time()
        net = psutil.net_io_counters()
        dt = max(now - self._prev_t, 0.001)
        rx = max(0, int((net.bytes_recv - self._prev_net.bytes_recv) / dt))
        tx = max(0, int((net.bytes_sent - self._prev_net.bytes_sent) / dt))
        self._prev_net, self._prev_t = net, now

        vm = psutil.virtual_memory()
        try:
            load1 = psutil.getloadavg()[0]
        except (AttributeError, OSError):
            load1 = None

        return {
            "hostname": self.hostname, "os": self.os_name,
            "cpuPercent": psutil.cpu_percent(None), "cpuCores": self.cores,
            "memTotal": vm.total, "memUsed": vm.total - vm.available, "memPercent": vm.percent,
            "disks": collect_disks(),
            "netRxBps": rx, "netTxBps": tx,
            "uptimeS": int(now - psutil.boot_time()), "load1m": load1,
            "processes": collect_processes(self.max_processes, self.cores),
            "connections": collect_connections(self.max_connections, self._names),
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", help="Backend base URL, e.g. http://10.0.0.5:5000")
    ap.add_argument("--key", help="Agent key shown when you add the server")
    ap.add_argument("--interval", type=float, default=5.0, help="Seconds between reports")
    ap.add_argument("--max-processes", type=int, default=150)
    ap.add_argument("--max-connections", type=int, default=500)
    ap.add_argument("--print-json", action="store_true",
                    help="Print one snapshot as JSON and exit (shows the API contract; no --url/--key needed)")
    args = ap.parse_args()

    collector = Collector(args.max_processes, args.max_connections)

    if args.print_json:
        time.sleep(1)  # let CPU counters accumulate
        print(json.dumps(collector.snapshot(), indent=2))
        return
    if not args.url or not args.key:
        ap.error("--url and --key are required (or use --print-json)")

    print(f"Agent started for {collector.hostname} → {args.url} every {args.interval}s")
    while True:
        time.sleep(args.interval)
        try:
            post(args.url, args.key, collector.snapshot())
        except urllib.error.HTTPError as e:
            print(f"[{time.strftime('%H:%M:%S')}] server rejected report: HTTP {e.code}", file=sys.stderr)
            if e.code == 401:
                sys.exit("Invalid agent key - check --key")
        except Exception as e:  # network blip: keep going
            print(f"[{time.strftime('%H:%M:%S')}] send failed: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()
