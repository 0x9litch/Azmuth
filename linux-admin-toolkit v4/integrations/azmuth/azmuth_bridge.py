#!/usr/bin/env python3
"""
Azmuth -> Linux Admin Toolkit dashboard bridge.

Azmuth (the TUI) collects metrics over SSH and exposes them on a read-only,
localhost-only HTTP API (127.0.0.1:8765, bearer token). This bridge runs next
to the TUI, reads that API and pushes the numbers to the dashboard backend's
/api/ingest, one dashboard "server" (agent key) per Azmuth server.

Neither project needs to change. Only the Python standard library is used.

    python azmuth_bridge.py --init        # writes bridge.json from Azmuth's server list
    (edit bridge.json: paste one agent key per server)
    python azmuth_bridge.py               # run
    python azmuth_bridge.py --once --dry-run   # print what would be sent, then exit
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

DEFAULT_CONFIG = "bridge.json"
DEFAULT_AZMUTH_URL = "http://127.0.0.1:8765"
DEFAULT_DASHBOARD_URL = "http://localhost:5000"
MIN_INTERVAL = 2.0


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# ----------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------
class HttpFail(Exception):
    """status is None for network errors (refused, timeout, bad JSON...)."""

    def __init__(self, status, detail):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def http_json(url, headers=None, body=None, timeout=8):
    data = None if body is None else json.dumps(body).encode()
    hdrs = dict(headers or {})
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method="GET" if data is None else "POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        raise HttpFail(exc.code, exc.read(300).decode("utf-8", "replace"))
    except (urllib.error.URLError, OSError) as exc:
        raise HttpFail(None, str(getattr(exc, "reason", exc)))
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        raise HttpFail(None, "response is not valid JSON")


# ----------------------------------------------------------------------
# config / token
# ----------------------------------------------------------------------
def default_token_path():
    # same rule as Azmuth's api/token.py
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "azmuth", "api-token")


def load_token(cfg):
    env = os.environ.get("AZMUTH_TOKEN", "").strip()
    if env:
        return env
    path = os.path.expanduser(cfg.get("azmuth_token_file") or default_token_path())
    try:
        with open(path, encoding="ascii") as fh:
            token = fh.read().strip()
    except OSError as exc:
        raise SystemExit(
            f"Cannot read the Azmuth API token at {path}: {exc}\n"
            "Start the API in the Azmuth TUI first (press A), run this bridge as the same user,\n"
            "or set the AZMUTH_TOKEN environment variable."
        )
    if not token:
        raise SystemExit(f"The Azmuth token file {path} is empty (start the API in the TUI with A).")
    return token


def load_config(path):
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except FileNotFoundError:
        raise SystemExit(f"{path} not found. Create it with:  python azmuth_bridge.py --init")
    except ValueError as exc:
        raise SystemExit(f"{path} is not valid JSON: {exc}")
    servers = cfg.get("servers", {})
    if isinstance(servers, list):                       # ["web-srv", "db-srv"]: names only (needs bridge_key)
        servers = {str(n): "" for n in servers}
    if not isinstance(servers, dict):
        raise SystemExit(f'{path}: "servers" must be a list of names or an object like {{"web-srv": "ak_..."}}')
    cfg["servers"] = servers
    cfg["bridge_key"] = (os.environ.get("BRIDGE_KEY") or str(cfg.get("bridge_key") or "")).strip()
    cfg.setdefault("azmuth_url", DEFAULT_AZMUTH_URL)
    cfg.setdefault("dashboard_url", DEFAULT_DASHBOARD_URL)
    cfg["interval"] = max(MIN_INTERVAL, float(cfg.get("interval", 5)))
    cfg["max_processes"] = max(1, min(500, int(cfg.get("max_processes", 150))))
    cfg["send_logs"] = bool(cfg.get("send_logs", True))
    cfg["send_incidents"] = bool(cfg.get("send_incidents", True))
    level = str(cfg.get("log_level", "WARNING")).upper()
    cfg["log_level"] = level if level in ("INFO", "WARNING", "ERROR", "CRITICAL") else "WARNING"
    cfg["max_log_batch"] = max(1, min(1000, int(cfg.get("max_log_batch", 500))))
    return cfg


def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # keys inside: owner only
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


# ----------------------------------------------------------------------
# mapping: Azmuth API  ->  dashboard ingest payload
# ----------------------------------------------------------------------
def _num(value, default=0.0):
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else default


def _int(value, default=0):
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else default


def build_payload(metrics, processes):
    """
    metrics   = the "metrics" object of GET /servers/{name}/metrics
    processes = the "processes" list of GET /servers/{name}/processes
    Returns the ingest payload, or None while Azmuth has not collected CPU and
    memory yet (the API uses null for "not collected yet").
    """
    if not isinstance(metrics, dict):
        return None
    mem = metrics.get("memory") or {}
    if metrics.get("cpu_percent") is None or mem.get("percent") is None:
        return None

    disk = metrics.get("disk_root") or {}
    disks = []
    if disk.get("total_bytes"):
        disks.append({
            "mount": "/",
            "total": _int(disk.get("total_bytes")),
            "used": _int(disk.get("used_bytes")),
            "percent": _num(disk.get("percent")),
        })

    load = metrics.get("load") or []
    load1 = load[0] if load and isinstance(load[0], (int, float)) else None
    os_name = metrics.get("os") or ""
    kernel = metrics.get("kernel")
    if kernel:
        os_name = f"{os_name} (kernel {kernel})".strip()

    procs = []
    for p in processes or []:
        if not isinstance(p, dict) or not isinstance(p.get("pid"), int):
            continue
        procs.append({
            "pid": p["pid"],
            "name": str(p.get("name") or "?"),
            "user": p.get("user"),
            "cpu": max(0.0, _num(p.get("cpu"))),      # same ps %CPU the TUI shows
            "mem": max(0, _int(p.get("rss_bytes"))),
            "status": p.get("state"),
        })

    return {
        "hostname": metrics.get("hostname"),
        "os": os_name or None,
        "cpuPercent": _num(metrics.get("cpu_percent")),
        "cpuCores": max(1, _int(metrics.get("cpus"), 1)),
        "memTotal": _int(mem.get("total_bytes")),
        "memUsed": _int(mem.get("used_bytes")),
        "memPercent": _num(mem.get("percent")),
        "disks": disks,
        # Azmuth does not collect network throughput or TCP connections (yet)
        "netRxBps": 0,
        "netTxBps": 0,
        "uptimeS": _int(metrics.get("uptime_seconds")),
        "load1m": load1,
        "processes": procs,
        "connections": [],
    }


def build_logs_payload(entries):
    out = []
    for e in entries or []:
        if not isinstance(e, dict) or not e.get("message"):
            continue
        out.append({
            "ts": e.get("ts"), "level": e.get("level"), "source": e.get("source"),
            "unit": e.get("unit") or None, "pid": e.get("pid") if isinstance(e.get("pid"), int) else None,
            "message": e.get("message"),
        })
    return {"entries": out}


def build_incident(detail, summary):
    """Azmuth incident (snake_case) -> dashboard IncidentItem (camelCase)."""
    d = detail or {}
    s = summary or {}
    return {
        "id": d.get("id") or s.get("id"),
        "severity": d.get("severity"), "status": d.get("status"), "category": d.get("category"),
        "title": d.get("title"), "rootCause": d.get("root_cause"),
        "confidence": d.get("confidence"), "confidenceReason": d.get("confidence_reason"),
        "impact": d.get("impact"),
        "affected": [str(a) for a in (d.get("affected") or [])],
        "checks": [{"title": c.get("title"), "command": c.get("command")}
                   for c in (d.get("checks") or []) if isinstance(c, dict)],
        "evidence": [{"ts": e.get("ts"), "source": e.get("source"), "unit": e.get("unit"),
                      "role": e.get("role"), "message": e.get("message")}
                     for e in (d.get("evidence") or []) if isinstance(e, dict)],
        "eventCount": _int(d.get("event_count"), 1), "recurring": _int(d.get("recurring"), 0),
        "previousId": d.get("previous_id"), "cleared": bool(d.get("cleared")),
        "firstSeen": d.get("first_seen"), "lastSeen": d.get("last_seen"),
        "createdAt": s.get("created_at") or d.get("first_seen"),
    }


def incident_signature(summary):
    return (summary.get("status"), summary.get("severity"), summary.get("event_count"),
            summary.get("last_seen"), bool(summary.get("cleared")), summary.get("title"))


# ----------------------------------------------------------------------
# bridge
# ----------------------------------------------------------------------
class Bridge:
    def __init__(self, cfg, dry_run=False):
        self.cfg = cfg
        self.dry_run = dry_run
        self.azmuth_base = cfg["azmuth_url"].rstrip("/") + "/api/v1"
        self.dashboard = cfg["dashboard_url"].rstrip("/")
        self.agent_keys = {n: k.strip() for n, k in cfg["servers"].items() if isinstance(k, str) and k.strip()}
        self.bridge_key = cfg.get("bridge_key") or ""
        # With a bridge key and no server list, every server Azmuth knows is sent (auto-registered in the dashboard).
        self.all_servers = bool(self.bridge_key) and not cfg["servers"]
        self.listed = set(cfg["servers"])
        self.token = load_token(cfg)
        self.last_sent = {}     # server -> Azmuth's last_collected.metrics we already pushed
        self.state = {}         # server -> last logged status (log on change only)
        self.azmuth_ok = None
        self.warned = set()
        self.logs_since = {}    # server -> newest log epoch already pushed
        self.inc_sent = {}      # (server, incident id) -> signature already pushed

    # --- who may be sent, and how it authenticates ----------------------
    def headers_for(self, name):
        """Auth headers for one server, or None when it must not be sent."""
        if name in self.agent_keys:
            return {"X-Agent-Key": self.agent_keys[name]}
        if self.bridge_key and (self.all_servers or name in self.listed):
            try:
                name.encode("ascii")
            except UnicodeEncodeError:
                return None
            return {"X-Bridge-Key": self.bridge_key, "X-Server-Name": name}
        return None

    # --- Azmuth side -------------------------------------------------
    def azmuth_get(self, path):
        return http_json(self.azmuth_base + path, {"Authorization": "Bearer " + self.token})

    def _azmuth_failed(self, exc):
        if exc.status == 401:
            # token rotated in the TUI? re-read it for the next cycle
            try:
                self.token = load_token(self.cfg)
            except SystemExit:
                pass
            msg = "Azmuth rejected the token (401). If you rotated it in the TUI, the bridge re-reads the file automatically."
        elif exc.status == 421:
            msg = "Azmuth refused the Host header (421): use http://127.0.0.1:8765 as azmuth_url."
        elif exc.status == 429:
            msg = "Azmuth rate limit reached (429): the 600 requests/minute are shared with other clients; raise 'interval'."
        elif exc.status is None:
            msg = f"Cannot reach Azmuth at {self.azmuth_base}: {exc.detail}. Is the TUI running with the API on (key A)?"
        else:
            msg = f"Azmuth error HTTP {exc.status}: {exc.detail[:150]}"
        if self.azmuth_ok is not False or self.state.get("_azmuth") != msg:
            log(msg)
        self.azmuth_ok = False
        self.state["_azmuth"] = msg

    # --- one cycle ---------------------------------------------------
    def cycle(self):
        try:
            listing = self.azmuth_get("/servers")
        except HttpFail as exc:
            self._azmuth_failed(exc)
            return
        if self.azmuth_ok is False:
            log("Azmuth API reachable again.")
        self.azmuth_ok = True

        servers = {s["name"]: s for s in (listing or {}).get("servers", []) if isinstance(s, dict) and "name" in s}

        for name in servers:
            if self.headers_for(name) is None and name not in self.warned:
                self.warned.add(name)
                why = "has an empty key and there is no bridge_key" if name in self.listed else "is not in bridge.json"
                log(f"'{name}' exists in Azmuth but {why}: skipped.")
        for name in self.listed:
            if name not in servers and ("missing", name) not in self.warned:
                self.warned.add(("missing", name))
                log(f"'{name}' is in bridge.json but Azmuth has no server with that name.")

        work = []
        for name, srv in servers.items():
            if self.headers_for(name) is None:
                continue
            if not srv.get("connected"):
                self._status(name, "disconnected",
                             f"{name}: not connected in Azmuth, nothing sent (the dashboard will show it offline).")
                self.last_sent.pop(name, None)
                continue
            work.append((name, srv))

        if work:
            with ThreadPoolExecutor(max_workers=min(8, len(work))) as pool:
                list(pool.map(lambda item: self._sync_all(*item), work))
        if self.cfg.get("send_incidents", True):
            self._sync_incidents(servers)

    def _sync_all(self, name, srv):
        self._sync_one(name, srv)
        if self.cfg.get("send_logs", True):
            self._sync_logs(name)

    def _push(self, name, path, body, what):
        """POST to the dashboard. True on success. Logs a problem once per change, never raises."""
        if self.dry_run:
            print(json.dumps({name: {what: body}}, indent=2, ensure_ascii=False), flush=True)
            return True
        try:
            http_json(self.dashboard + path, self.headers_for(name), body)
            return True
        except HttpFail as exc:
            if exc.status == 401:
                msg = f"{name}: the dashboard rejected its agent key (401) while sending {what}."
            elif exc.status == 404:
                msg = f"{name}: the dashboard has no {path} endpoint: update the backend."
            elif exc.status is None:
                msg = f"{name}: cannot reach the dashboard at {self.dashboard} while sending {what}: {exc.detail}"
            else:
                msg = f"{name}: dashboard error HTTP {exc.status} while sending {what}: {exc.detail[:150]}"
            self._status(f"{name}:{what}", f"err:{exc.status}", msg)
            return False

    def _sync_logs(self, name):
        quoted = urllib.parse.quote(name, safe="")
        since = self.logs_since.get(name, 0)
        try:
            res = self.azmuth_get(
                f"/servers/{quoted}/logs?level={self.cfg['log_level']}&since={since}&limit={self.cfg['max_log_batch']}") or {}
        except HttpFail as exc:
            self._status(f"{name}:logs_read", f"err:{exc.status}", f"{name}: reading logs failed: HTTP {exc.status} {exc.detail[:100]}")
            return
        entries = res.get("entries") or []
        if not entries:
            return
        newest = max((e.get("epoch") or 0) for e in entries if isinstance(e, dict))
        if self._push(name, "/api/ingest/logs", build_logs_payload(entries), "logs"):
            self.logs_since[name] = max(since, newest)
            self._status(f"{name}:logs", "ok", f"{name}: sending logs ({self.cfg['log_level']} and above).")

    def _sync_incidents(self, servers):
        try:
            res = self.azmuth_get("/incidents?status=all&limit=500") or {}
        except HttpFail as exc:
            self._status("_incidents_read", f"err:{exc.status}", f"reading incidents failed: HTTP {exc.status} {exc.detail[:100]}")
            return
        per_server = {}
        for inc in res.get("incidents") or []:
            if not isinstance(inc, dict) or self.headers_for(inc.get("server")) is None or inc.get("server") not in servers:
                continue
            if self.inc_sent.get((inc["server"], inc.get("id"))) == incident_signature(inc):
                continue
            per_server.setdefault(inc["server"], []).append(inc)

        for name, items in per_server.items():
            batch = []
            for summary in items[:50]:      # a first run with a long history is sent over several cycles
                try:
                    detail = self.azmuth_get("/incidents/" + urllib.parse.quote(str(summary["id"]), safe=""))
                except HttpFail as exc:
                    self._status(f"{name}:inc_read", f"err:{exc.status}",
                                 f"{name}: reading incident {summary.get('id')} failed: HTTP {exc.status}")
                    continue
                batch.append((summary, build_incident(detail, summary)))
            if batch and self._push(name, "/api/ingest/incidents", {"incidents": [b for _, b in batch]}, "incidents"):
                for summary, _ in batch:
                    self.inc_sent[(name, summary["id"])] = incident_signature(summary)
                self._status(f"{name}:incidents", "ok", f"{name}: sent {len(batch)} incident(s).")

    def _status(self, name, status, message):
        if self.state.get(name) != status:
            self.state[name] = status
            log(message)

    def _sync_one(self, name, srv):
        collected = (srv.get("last_collected") or {}).get("metrics")
        if collected is None:
            self._status(name, "not_ready", f"{name}: Azmuth has not collected metrics yet, waiting.")
            return
        if self.last_sent.get(name) == collected:
            return  # nothing new since the last push: do not re-send stale numbers

        quoted = urllib.parse.quote(name, safe="")
        try:
            metrics = (self.azmuth_get(f"/servers/{quoted}/metrics") or {}).get("metrics")
            procs = (self.azmuth_get(
                f"/servers/{quoted}/processes?sort=cpu&limit={self.cfg['max_processes']}") or {}).get("processes")
        except HttpFail as exc:
            self._status(name, "azmuth_error", f"{name}: reading Azmuth failed: HTTP {exc.status} {exc.detail[:120]}")
            return

        payload = build_payload(metrics, procs)
        if payload is None:
            self._status(name, "not_ready", f"{name}: CPU/memory not available yet, waiting.")
            return

        if self.dry_run:
            print(json.dumps({name: payload}, indent=2, ensure_ascii=False), flush=True)
            self.last_sent[name] = collected
            return

        try:
            http_json(self.dashboard + "/api/ingest", self.headers_for(name), payload)
        except HttpFail as exc:
            if exc.status == 401:
                msg = f"{name}: the dashboard rejected the key (401). Check the agent key / bridge_key in bridge.json and N8n/Bridge__ApiKey on the backend."
            elif exc.status is None:
                msg = f"{name}: cannot reach the dashboard at {self.dashboard}: {exc.detail}"
            else:
                msg = f"{name}: dashboard error HTTP {exc.status}: {exc.detail[:150]}"
            self._status(name, "dashboard_error:" + str(exc.status), msg)
            return  # not marked as sent: retried next cycle

        self.last_sent[name] = collected
        self._status(name, "ok", f"{name}: sending to the dashboard.")


# ----------------------------------------------------------------------
# commands
# ----------------------------------------------------------------------
def cmd_init(args):
    if os.path.exists(args.config) and not args.force:
        raise SystemExit(f"{args.config} already exists (use --force to overwrite it).")
    base_cfg = {"azmuth_url": args.azmuth_url}
    token = load_token(base_cfg)
    try:
        listing = http_json(args.azmuth_url.rstrip("/") + "/api/v1/servers", {"Authorization": "Bearer " + token})
    except HttpFail as exc:
        raise SystemExit(f"Cannot read Azmuth's server list ({exc.status or 'network'}: {exc.detail}).\n"
                         "Start the TUI, connect your servers and press A to turn the API on.")
    names = [s["name"] for s in (listing or {}).get("servers", []) if isinstance(s, dict) and "name" in s]
    cfg = {
        "azmuth_url": args.azmuth_url,
        "dashboard_url": args.dashboard_url,
        "interval": 5,
        "max_processes": 150,
        "bridge_key": "",
        "servers": names,
        "send_logs": True, "log_level": "WARNING", "send_incidents": True,
    }
    write_private(args.config, json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")
    print(f"Wrote {args.config} with {len(names)} server(s): {', '.join(names) or '(none yet)'}")
    print('Next: put the backend\'s Bridge__ApiKey value in bridge.json ("bridge_key"), then run the bridge again')
    print("without --init. Servers appear in the dashboard by themselves. (Old way: one agent key per server,")
    print('"servers": {"name": "ak_..."}, still works.)')


def main():
    ap = argparse.ArgumentParser(description="Push Azmuth metrics to the Linux Admin Toolkit dashboard.")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--init", action="store_true", help="create bridge.json from Azmuth's server list")
    ap.add_argument("--force", action="store_true", help="with --init: overwrite an existing file")
    ap.add_argument("--azmuth-url", default=DEFAULT_AZMUTH_URL, help="with --init")
    ap.add_argument("--dashboard-url", default=DEFAULT_DASHBOARD_URL, help="with --init")
    ap.add_argument("--once", action="store_true", help="run a single cycle and exit")
    ap.add_argument("--dry-run", action="store_true", help="print payloads instead of sending them")
    args = ap.parse_args()

    if args.init:
        return cmd_init(args)

    cfg = load_config(args.config)
    bridge = Bridge(cfg, dry_run=args.dry_run)
    if not bridge.agent_keys and not bridge.bridge_key:
        raise SystemExit(f"{args.config}: set \"bridge_key\" (recommended) or one agent key per server under \"servers\".")
    who = "all Azmuth servers (auto-registered)" if bridge.all_servers else ", ".join(sorted(bridge.listed)) or "(none)"
    log(f"Bridge started: Azmuth {cfg['azmuth_url']} -> dashboard {cfg['dashboard_url']} "
        f"every {cfg['interval']:g}s, servers: {who}")

    try:
        while True:
            started = time.monotonic()
            bridge.cycle()
            if args.once:
                return
            time.sleep(max(0.5, cfg["interval"] - (time.monotonic() - started)))
    except KeyboardInterrupt:
        log("Stopped.")


if __name__ == "__main__":
    main()
