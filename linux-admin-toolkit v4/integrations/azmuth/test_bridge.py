"""
Tests for azmuth_bridge.py with a fake Azmuth API and a fake dashboard.

    python test_bridge.py

The fake Azmuth enforces the same rules as the real one (Host header must be
localhost/127.0.0.1, bearer token) and returns the same JSON shapes as
Azmuth's docs/examples. The fake dashboard validates the payload against the
types of the backend's IngestPayload record.
"""
import copy
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import azmuth_bridge as ab

TOKEN = "t" * 43
GOOD_KEY = "ak_good"
BRIDGE_KEY = "b" * 40

METRICS = {
    "collected_at": "2026-11-25T23:16:54Z",
    "cpu_percent": 24.0,
    "memory": {"percent": 5.8, "used_bytes": 489340928, "total_bytes": 8413396992},
    "disk_root": {"percent": 29.0, "used_bytes": 12865843200, "total_bytes": 270553174016},
    "load": [0.36, 0.3, 0.13],
    "cpus": 2,
    "uptime_seconds": 404,
    "hostname": "vm",
    "os": "Ubuntu 24.04.5 LTS",
    "kernel": "6.18.44-fc-v880",
}
PROCESSES = [
    {"pid": 1123, "ppid": 1, "user": "mysql", "cpu": 23.4, "mem": 11.8, "rss_bytes": 958525440,
     "elapsed_seconds": 86012, "state": "Ssl", "name": "mysqld", "command": "/usr/sbin/mysqld"},
    {"pid": 3301, "ppid": 3290, "user": None, "cpu": 0.1, "mem": 0.1, "rss_bytes": 8650752,
     "elapsed_seconds": 120, "state": "S", "name": "backup.sh", "command": "/bin/bash /opt/backup.sh"},
]


INC_SUMMARY = {"id": "INC-0001", "server": "web-srv", "severity": "error", "status": "open", "cleared": False,
               "category": "memory", "title": "OOM killer terminated java", "root_cause": "Memory exhaustion",
               "confidence": "high", "created_at": "2026-11-25T23:16:54Z", "first_seen": "2026-11-25T23:16:54Z",
               "last_seen": "2026-11-25T23:16:54Z", "event_count": 1, "recurring": 0}
INC_DETAIL = dict(INC_SUMMARY, confidence_reason="kernel names the process", impact="A process was killed.",
                  affected=["mysql.service"], checks=[{"title": "Memory", "command": "free -h"}],
                  previous_id=None,
                  evidence=[{"ts": "2026-11-25T23:16:54Z", "source": "kernel", "unit": "", "role": "cause",
                             "message": "Out of memory: Killed process 1234 (java)"}])


def server_entry(name, connected=True, collected="2026-11-25T23:16:54Z"):
    return {"name": name, "host": "127.0.0.1", "port": 22, "connected": connected, "ping": None,
            "active_incidents": 0, "worst_severity": None,
            "last_collected": {"metrics": collected} if collected else {}, "collection_errors": {}}


class FakeAzmuth(BaseHTTPRequestHandler):
    state = {}

    def log_message(self, *a):
        pass

    def _send(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        st = self.state
        host = self.headers.get("Host", "").rsplit(":", 1)[0]
        if host not in ("127.0.0.1", "localhost"):
            return self._send(421, {"error": {"code": "bad_host"}})
        if self.headers.get("Authorization") != "Bearer " + st["token"]:
            return self._send(401, {"error": {"code": "unauthorized"}})
        st["requests"].append(self.path)
        path = self.path.split("?")[0]
        if path == "/api/v1/servers":
            return self._send(200, {"servers": st["servers"]})
        parts = path.strip("/").split("/")          # api v1 servers NAME metrics|processes
        if len(parts) == 5 and parts[:3] == ["api", "v1", "servers"]:
            if parts[4] == "metrics":
                return self._send(200, {"server": parts[3], "metrics": st["metrics"]})
            if parts[4] == "processes":
                return self._send(200, {"server": parts[3], "processes": st["processes"], "total": len(st["processes"])})
        if path == "/api/v1/incidents":
            return self._send(200, {"now": 1.0, "incidents": st["incidents"]})
        if len(parts) == 4 and parts[:3] == ["api", "v1", "incidents"]:
            d = st["incident_details"].get(parts[3])
            return self._send(200, d) if d else self._send(404, {"error": {"code": "not_found"}})
        if len(parts) == 5 and parts[:3] == ["api", "v1", "servers"] and parts[4] == "logs":
            q = dict(x.split("=", 1) for x in self.path.split("?", 1)[1].split("&")) if "?" in self.path else {}
            since = float(q.get("since", 0))
            entries = [e for e in st["logs"].get(parts[3], []) if e["epoch"] > since]
            return self._send(200, {"server": parts[3], "count": len(entries), "entries": entries})
        self._send(404, {"error": {"code": "not_found"}})


def validate_ingest(p):
    """Mirror the types of the C# IngestPayload / DiskInfo / ProcInfo / ConnInfo records."""
    def is_int(v): return isinstance(v, int) and not isinstance(v, bool)
    def is_num(v): return isinstance(v, (int, float)) and not isinstance(v, bool)
    for f in ("cpuPercent", "memPercent"):
        assert is_num(p[f]), f
    for f in ("cpuCores", "memTotal", "memUsed", "netRxBps", "netTxBps", "uptimeS"):
        assert is_int(p[f]), f
    assert p.get("load1m") is None or is_num(p["load1m"])
    assert p.get("hostname") is None or isinstance(p["hostname"], str)
    for d in p["disks"]:
        assert isinstance(d["mount"], str) and is_int(d["total"]) and is_int(d["used"]) and is_num(d["percent"])
    for x in p["processes"]:
        assert is_int(x["pid"]) and isinstance(x["name"], str) and is_num(x["cpu"]) and is_int(x["mem"])
        assert x.get("user") is None or isinstance(x["user"], str)
    assert p["connections"] == []


class FakeDashboard(BaseHTTPRequestHandler):
    state = {}

    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length))
        key = self.headers.get("X-Agent-Key", "")
        if not key and self.headers.get("X-Bridge-Key") == BRIDGE_KEY:
            key = "bridge:" + self.headers.get("X-Server-Name", "")       # auto-registered by name
            self.state["keys"].add(key)
        if self.path not in ("/api/ingest", "/api/ingest/logs", "/api/ingest/incidents") or key not in self.state["keys"]:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/api/ingest/logs":
            self.state["logs"].append((key, payload))
        elif self.path == "/api/ingest/incidents":
            self.state["incidents"].append((key, payload))
        else:
            validate_ingest(payload)
            self.state["received"].append((key, payload))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


def serve(handler):
    httpd = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


class BridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.az = serve(FakeAzmuth)
        cls.db = serve(FakeDashboard)
        os.environ["AZMUTH_TOKEN"] = TOKEN

    @classmethod
    def tearDownClass(cls):
        cls.az.shutdown()
        cls.db.shutdown()

    def setUp(self):
        FakeAzmuth.state.update(
            token=TOKEN, requests=[], metrics=copy.deepcopy(METRICS), processes=copy.deepcopy(PROCESSES),
            servers=[server_entry("web-srv"), server_entry("db-srv"), server_entry("off-srv", connected=False),
                     server_entry("nokey-srv")])
        FakeAzmuth.state.update(
            logs={"web-srv": [
                {"ts": "2026-11-25T23:16:54Z", "epoch": 100.0, "level": "ERROR", "source": "kernel", "unit": "",
                 "pid": None, "message": "Out of memory: Killed process 1234 (java)"},
                {"ts": "2026-11-25T23:17:00Z", "epoch": 106.0, "level": "WARNING", "source": "app", "unit": "nginx.service",
                 "pid": 7, "message": "upstream slow"}]},
            incidents=[dict(INC_SUMMARY), dict(INC_SUMMARY, id="INC-0002", server="other-srv")],
            incident_details={"INC-0001": copy.deepcopy(INC_DETAIL), "INC-0002": dict(INC_DETAIL, id="INC-0002")})
        FakeDashboard.state.update(keys={GOOD_KEY, "ak_db"}, received=[], logs=[], incidents=[])

    def bridge(self, servers=None, **kw):
        cfg = {
            "azmuth_url": f"http://127.0.0.1:{self.az.server_port}",
            "dashboard_url": f"http://127.0.0.1:{self.db.server_port}",
            "interval": 5, "max_processes": 150, "send_logs": False, "send_incidents": False,
            "servers": servers if servers is not None else {"web-srv": GOOD_KEY, "db-srv": "ak_db", "off-srv": "ak_off"},
        }
        return ab.Bridge(cfg, **kw)

    # ---- mapping ----
    def test_build_payload_maps_every_field(self):
        p = ab.build_payload(METRICS, PROCESSES)
        validate_ingest(p)
        self.assertEqual(p["cpuPercent"], 24.0)
        self.assertEqual(p["cpuCores"], 2)
        self.assertEqual(p["memTotal"], 8413396992)
        self.assertEqual(p["memUsed"], 489340928)
        self.assertEqual(p["disks"], [{"mount": "/", "total": 270553174016, "used": 12865843200, "percent": 29.0}])
        self.assertEqual(p["load1m"], 0.36)
        self.assertEqual(p["uptimeS"], 404)
        self.assertEqual(p["os"], "Ubuntu 24.04.5 LTS (kernel 6.18.44-fc-v880)")
        self.assertEqual([x["pid"] for x in p["processes"]], [1123, 3301])
        self.assertEqual(p["processes"][0]["mem"], 958525440)      # rss_bytes -> bytes
        self.assertEqual(p["processes"][0]["status"], "Ssl")
        self.assertIsNone(p["processes"][1]["user"])

    def test_not_collected_yet_returns_none(self):
        m = copy.deepcopy(METRICS); m["cpu_percent"] = None
        self.assertIsNone(ab.build_payload(m, PROCESSES))
        m = copy.deepcopy(METRICS); m["memory"] = None
        self.assertIsNone(ab.build_payload(m, PROCESSES))
        self.assertIsNone(ab.build_payload(None, []))

    def test_missing_disk_and_load_are_ok(self):
        m = copy.deepcopy(METRICS); m["disk_root"] = None; m["load"] = [None, None, None]
        p = ab.build_payload(m, [])
        validate_ingest(p)
        self.assertEqual(p["disks"], [])
        self.assertIsNone(p["load1m"])

    # ---- full cycle ----
    def test_sends_connected_servers_with_keys_only(self):
        self.bridge().cycle()
        keys = sorted(k for k, _ in FakeDashboard.state["received"])
        self.assertEqual(keys, sorted([GOOD_KEY, "ak_db"]))      # off-srv disconnected, nokey-srv has no key

    def test_no_resend_until_azmuth_collects_again(self):
        b = self.bridge()
        b.cycle(); b.cycle()
        self.assertEqual(len(FakeDashboard.state["received"]), 2)       # one per server, not four
        for s in FakeAzmuth.state["servers"]:
            s["last_collected"] = {"metrics": "2026-11-25T23:17:00Z"}
        b.cycle()
        self.assertEqual(len(FakeDashboard.state["received"]), 4)

    def test_stale_azmuth_data_is_not_pushed_forever(self):
        b = self.bridge({"web-srv": GOOD_KEY})
        b.cycle()
        FakeAzmuth.state["requests"].clear()
        b.cycle()                                                        # timestamp unchanged
        self.assertEqual(FakeAzmuth.state["requests"], ["/api/v1/servers"])   # only the cheap list call

    def test_wrong_agent_key_does_not_crash_and_retries(self):
        b = self.bridge({"web-srv": "ak_wrong"})
        b.cycle()
        self.assertEqual(FakeDashboard.state["received"], [])
        FakeDashboard.state["keys"].add("ak_wrong")
        b.cycle()                                                        # retried because it was never marked sent
        self.assertEqual(len(FakeDashboard.state["received"]), 1)

    def test_bad_azmuth_token_is_handled(self):
        FakeAzmuth.state["token"] = "other"
        b = self.bridge()
        b.cycle()
        self.assertEqual(FakeDashboard.state["received"], [])
        self.assertFalse(b.azmuth_ok)
        FakeAzmuth.state["token"] = TOKEN
        b.cycle()
        self.assertTrue(b.azmuth_ok)
        self.assertEqual(len(FakeDashboard.state["received"]), 2)

    def test_azmuth_down_is_handled(self):
        b = self.bridge()
        b.azmuth_base = "http://127.0.0.1:1/api/v1"                      # nothing listens there
        b.cycle()
        self.assertFalse(b.azmuth_ok)
        self.assertEqual(FakeDashboard.state["received"], [])

    def test_dashboard_down_is_handled(self):
        b = self.bridge()
        b.dashboard = "http://127.0.0.1:1"
        b.cycle()                                                        # must not raise
        self.assertEqual(b.last_sent, {})

    def test_metrics_not_ready_is_skipped(self):
        FakeAzmuth.state["metrics"]["cpu_percent"] = None
        self.bridge({"web-srv": GOOD_KEY}).cycle()
        self.assertEqual(FakeDashboard.state["received"], [])

    def test_dry_run_sends_nothing(self):
        self.bridge({"web-srv": GOOD_KEY}, dry_run=True).cycle()
        self.assertEqual(FakeDashboard.state["received"], [])

    def test_disconnect_then_reconnect_sends_again(self):
        b = self.bridge({"web-srv": GOOD_KEY})
        b.cycle()
        FakeAzmuth.state["servers"][0]["connected"] = False
        b.cycle()
        FakeAzmuth.state["servers"][0]["connected"] = True               # same timestamp as before
        b.cycle()
        self.assertEqual(len(FakeDashboard.state["received"]), 2)

    # ---- logs & incidents ----
    def bridge_full(self, servers=None):
        b = self.bridge(servers)
        b.cfg.update(send_logs=True, send_incidents=True, log_level="WARNING", max_log_batch=500)
        return b

    def test_logs_are_sent_once_and_incrementally(self):
        b = self.bridge_full({"web-srv": GOOD_KEY})
        b.cycle()
        self.assertEqual(len(FakeDashboard.state["logs"]), 1)
        entries = FakeDashboard.state["logs"][0][1]["entries"]
        self.assertEqual([e["level"] for e in entries], ["ERROR", "WARNING"])
        self.assertIsNone(entries[0]["unit"])                      # "" -> null
        b.cycle()
        self.assertEqual(len(FakeDashboard.state["logs"]), 1)       # nothing new: nothing sent
        FakeAzmuth.state["logs"]["web-srv"].append(
            {"ts": "2026-11-25T23:18:00Z", "epoch": 200.0, "level": "ERROR", "source": "app", "unit": "", "pid": None, "message": "boom"})
        b.cycle()
        self.assertEqual([e["message"] for e in FakeDashboard.state["logs"][1][1]["entries"]], ["boom"])

    def test_failed_logs_push_is_retried_without_loss(self):
        b = self.bridge_full({"web-srv": "ak_wrong"})
        b.cycle()
        self.assertEqual(FakeDashboard.state["logs"], [])
        FakeDashboard.state["keys"].add("ak_wrong")
        b.cycle()
        self.assertEqual(len(FakeDashboard.state["logs"][0][1]["entries"]), 2)

    def test_incident_is_mapped_and_sent_for_keyed_servers_only(self):
        b = self.bridge_full({"web-srv": GOOD_KEY})
        b.cycle()
        sent = FakeDashboard.state["incidents"]
        self.assertEqual(len(sent), 1)                              # INC-0002 belongs to a server with no key
        inc = sent[0][1]["incidents"][0]
        self.assertEqual(inc["id"], "INC-0001")
        self.assertEqual(inc["rootCause"], "Memory exhaustion")
        self.assertEqual(inc["eventCount"], 1)
        self.assertEqual(inc["affected"], ["mysql.service"])
        self.assertEqual(inc["checks"], [{"title": "Memory", "command": "free -h"}])
        self.assertEqual(inc["evidence"][0]["role"], "cause")
        self.assertEqual(inc["createdAt"], "2026-11-25T23:16:54Z")

    def test_incident_resent_only_when_it_changes(self):
        b = self.bridge_full({"web-srv": GOOD_KEY})
        b.cycle(); b.cycle()
        self.assertEqual(len(FakeDashboard.state["incidents"]), 1)
        FakeAzmuth.state["incidents"][0].update(status="resolved", event_count=3, last_seen="2026-11-25T23:30:00Z")
        FakeAzmuth.state["incident_details"]["INC-0001"].update(status="resolved", event_count=3)
        b.cycle()
        self.assertEqual(len(FakeDashboard.state["incidents"]), 2)
        self.assertEqual(FakeDashboard.state["incidents"][1][1]["incidents"][0]["status"], "resolved")

    def test_old_azmuth_without_logs_endpoint_does_not_crash(self):
        FakeAzmuth.state["logs"] = {}
        b = self.bridge_full({"web-srv": GOOD_KEY})
        b.cycle()                                                   # no logs: nothing sent, no exception
        self.assertEqual(FakeDashboard.state["logs"], [])

    def test_build_logs_payload_drops_empty_messages(self):
        p = ab.build_logs_payload([{"message": ""}, {"message": "x", "level": "ERROR", "pid": "no"}, "junk"])
        self.assertEqual(len(p["entries"]), 1)
        self.assertIsNone(p["entries"][0]["pid"])

    # ---- single bridge key / auto-registration ----
    def bridge_auto(self, servers=None):
        cfg = {"azmuth_url": f"http://127.0.0.1:{self.az.server_port}",
               "dashboard_url": f"http://127.0.0.1:{self.db.server_port}", "interval": 5, "max_processes": 150,
               "send_logs": False, "send_incidents": False, "bridge_key": BRIDGE_KEY,
               "servers": servers if servers is not None else {}}
        return ab.Bridge(cfg)

    def test_bridge_key_sends_every_connected_server_by_name(self):
        b = self.bridge_auto()
        self.assertTrue(b.all_servers)
        b.cycle()
        keys = sorted(k for k, _ in FakeDashboard.state["received"])
        self.assertEqual(keys, ["bridge:db-srv", "bridge:nokey-srv", "bridge:web-srv"])   # off-srv is disconnected

    def test_bridge_key_with_name_list_only_sends_listed(self):
        b = self.bridge_auto({"web-srv": ""})
        self.assertFalse(b.all_servers)
        b.cycle()
        self.assertEqual([k for k, _ in FakeDashboard.state["received"]], ["bridge:web-srv"])

    def test_agent_key_wins_over_bridge_key_for_the_same_server(self):
        b = self.bridge_auto({"web-srv": GOOD_KEY, "db-srv": ""})
        b.cycle()
        self.assertEqual(sorted(k for k, _ in FakeDashboard.state["received"]), sorted([GOOD_KEY, "bridge:db-srv"]))

    def test_wrong_bridge_key_is_rejected_and_not_fatal(self):
        b = self.bridge_auto()
        b.bridge_key = "w" * 40
        b.cycle()
        self.assertEqual(FakeDashboard.state["received"], [])

    def test_non_ascii_server_name_is_skipped_not_crashing(self):
        b = self.bridge_auto()
        self.assertIsNone(b.headers_for("سيرفر"))

    def test_load_config_accepts_name_list_and_env_key(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"servers": ["a", "b"], "bridge_key": "from-file"}, fh)
        try:
            cfg = ab.load_config(fh.name)
            self.assertEqual(cfg["servers"], {"a": "", "b": ""})
            self.assertEqual(cfg["bridge_key"], "from-file")
            os.environ["BRIDGE_KEY"] = "from-env"
            self.assertEqual(ab.load_config(fh.name)["bridge_key"], "from-env")
        finally:
            os.environ.pop("BRIDGE_KEY", None)
            os.unlink(fh.name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
