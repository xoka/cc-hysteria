#!/usr/bin/env python3
# FORK (cc): measurement for patch 3 (CC-FORK.md, 3.3 and 6).
"""Recovery time of a Hysteria 2 client (Xray) after a server restart.

One variant per run: start a local HTTP target, the Xray client (SOCKS inbound,
hysteria outbound) and the Hysteria server, probe the target through SOCKS
every --interval seconds (each probe in its own thread, so a hanging probe does
not delay the next one), restart the server N times and record, per restart:

  down_s      kill -> new server process started
  recovery_s  new server started -> first successful probe that started after it
  failed      probes started after the restart that failed before the success

Everything binds to 127.0.0.1. Stdlib only. Usage: see --help.
"""

import argparse
import hashlib
import http.server
import json
import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

PASSWORD = "srk-stand-password"
SERVER_NAME = "srk.test"


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def probe(socks_port, http_port, timeout):
    """GET http://127.0.0.1:http_port/ through SOCKS5; True on a 200 'ok'."""
    deadline = time.monotonic() + timeout
    try:
        with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout) as s:
            def left():
                r = deadline - time.monotonic()
                if r <= 0:
                    raise TimeoutError
                return r

            s.settimeout(left())
            s.sendall(b"\x05\x01\x00")
            if s.recv(2) != b"\x05\x00":
                return False
            s.settimeout(left())
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", http_port))
            rep = b""
            while len(rep) < 10:
                s.settimeout(left())
                chunk = s.recv(10 - len(rep))
                if not chunk:
                    return False
                rep += chunk
            if rep[1] != 0:
                return False
            s.settimeout(left())
            s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            # Stop at the end of the body, not at EOF: Xray holds the client
            # side open for policy downlinkOnly (1 s) after the target closes.
            data = b""
            while b"\r\n\r\n" not in data or not data.endswith(b"ok\n"):
                s.settimeout(left())
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            return data.startswith(b"HTTP/1.") and b" 200 " in data.split(b"\r\n", 1)[0] and data.endswith(b"\r\n\r\nok\n")
    except (OSError, TimeoutError) as e:
        if os.environ.get("SRK_DEBUG"):
            print("probe:", repr(e), file=sys.stderr, flush=True)
        return False


class Prober:
    def __init__(self, socks_port, http_port, interval, timeout):
        self.socks_port, self.http_port = socks_port, http_port
        self.interval, self.timeout = interval, timeout
        self.lock = threading.Lock()
        self.results = []  # (start, end, ok), monotonic
        self.stop = threading.Event()

    def _one(self):
        t0 = time.monotonic()
        ok = probe(self.socks_port, self.http_port, self.timeout)
        with self.lock:
            self.results.append((t0, time.monotonic(), ok))

    def run(self):
        nxt = time.monotonic()
        while not self.stop.is_set():
            threading.Thread(target=self._one, daemon=True).start()
            nxt += self.interval
            self.stop.wait(max(0.0, nxt - time.monotonic()))

    def snapshot(self):
        with self.lock:
            return list(self.results)


def cert_pin(cert_path):
    with open(cert_path, encoding="ascii") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    return hashlib.sha256(der).hexdigest()


def write_configs(a, workdir):
    server_yaml = os.path.join(workdir, "server-%s.yaml" % a.variant)
    with open(server_yaml, "w", encoding="utf-8") as f:
        f.write("listen: 127.0.0.1:%d\n" % a.hy_port)
        f.write("tls:\n  cert: %s\n  key: %s\n" % (json.dumps(os.path.abspath(a.cert)), json.dumps(os.path.abspath(a.key))))
        f.write("auth:\n  type: password\n  password: %s\n" % PASSWORD)
        if a.disable_stateless_reset:
            f.write("quic:\n  disableStatelessReset: true\n")
    xray_json = os.path.join(workdir, "xray-%s.json" % a.variant)
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks", "listen": "127.0.0.1", "port": a.socks_port, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": [{
            "tag": "hy2", "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": a.hy_port},
            "streamSettings": {
                "network": "hysteria",
                "hysteriaSettings": {"version": 2, "auth": PASSWORD},
                "security": "tls",
                "tlsSettings": {"serverName": SERVER_NAME, "alpn": ["h3"], "pinnedPeerCertSha256": cert_pin(a.cert)},
            },
        }],
    }
    with open(xray_json, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1)
    return server_yaml, xray_json


def start_server(a, server_yaml, logdir, i):
    log = open(os.path.join(logdir, "server-%s-%02d.log" % (a.variant, i)), "wb")
    p = subprocess.Popen([a.hysteria, "server", "-c", server_yaml], stdout=log, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL)
    return p, log


def stop_process(p, how):
    if p.poll() is None:
        if how == "term" and os.name == "posix":
            p.send_signal(signal.SIGTERM)
        else:
            p.kill()
    p.wait()


def wait_warm(prober, since, need, limit):
    """Wait for `need` consecutive successful probes that started after `since`."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        res = sorted((r for r in prober.snapshot() if r[0] >= since), key=lambda r: r[0])
        run = 0
        for r in res:
            run = run + 1 if r[2] else 0
        if run >= need:
            return True
        time.sleep(0.1)
    return False


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--variant", required=True)
    ap.add_argument("--hysteria", required=True)
    ap.add_argument("--xray", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--hy-port", type=int, required=True)
    ap.add_argument("--socks-port", type=int, required=True)
    ap.add_argument("--http-port", type=int, required=True)
    ap.add_argument("--disable-stateless-reset", action="store_true")
    ap.add_argument("-n", type=int, default=5)
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--probe-timeout", type=float, default=1.0)
    ap.add_argument("--max-wait", type=float, default=90.0)
    ap.add_argument("--warm", type=int, default=6, help="consecutive successes before each restart")
    ap.add_argument("--stop", choices=["term", "kill"], default="term", help="term = SIGTERM (systemctl restart)")
    a = ap.parse_args()

    workdir = os.path.abspath(a.workdir)
    logdir = os.path.join(workdir, "logs")
    os.makedirs(logdir, exist_ok=True)
    server_yaml, xray_json = write_configs(a, workdir)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", a.http_port), Target)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    xlog = open(os.path.join(logdir, "xray-%s.log" % a.variant), "wb")
    xray = subprocess.Popen([a.xray, "run", "-c", xray_json], stdout=xlog, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL)
    server, slog = start_server(a, server_yaml, logdir, 0)
    prober = Prober(a.socks_port, a.http_port, a.interval, a.probe_timeout)
    threading.Thread(target=prober.run, daemon=True).start()

    rows = []
    t_origin = time.monotonic()
    wall_origin = time.time()
    try:
        if not wait_warm(prober, t_origin, a.warm, 60):
            raise SystemExit("variant %s: no warm connection within 60 s (see %s)" % (a.variant, logdir))
        for i in range(1, a.n + 1):
            if i > 1 and not wait_warm(prober, rows[-1]["_t_start"], a.warm, 120):
                raise SystemExit("variant %s: not warm again before restart %d" % (a.variant, i))
            t_kill = time.monotonic()
            stop_process(server, a.stop)
            slog.close()
            server, slog = start_server(a, server_yaml, logdir, i)
            t_start = time.monotonic()
            recovery, failed = None, 0
            end = t_start + a.max_wait
            while time.monotonic() < end:
                res = sorted((r for r in prober.snapshot() if r[0] >= t_start), key=lambda r: r[0])
                oks = [r for r in res if r[2]]
                if oks:
                    first = oks[0]
                    recovery = first[1] - t_start
                    failed = sum(1 for r in res if not r[2] and r[0] < first[0])
                    break
                time.sleep(0.05)
            row = {
                "variant": a.variant, "restart": i,
                "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(wall_origin + (t_kill - t_origin))),
                "down_s": round(t_start - t_kill, 3),
                "recovery_s": None if recovery is None else round(recovery, 2),
                "failed": failed, "_t_start": t_start,
            }
            rows.append(row)
            print("%-14s restart %d  down %.3f s  recovery %s s  failed probes %d" % (
                a.variant, i, row["down_s"], "TIMEOUT(>%g)" % a.max_wait if recovery is None else "%.2f" % recovery,
                failed), flush=True)
            if recovery is None:
                break
    finally:
        prober.stop.set()
        stop_process(server, a.stop)
        slog.close()
        stop_process(xray, "kill")
        xlog.close()
        httpd.shutdown()
        for r in rows:
            r["restart_at_s"] = round(r.pop("_t_start") - t_origin, 3)
        with open(os.path.join(workdir, "result-%s.json" % a.variant), "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=1)
        with open(os.path.join(workdir, "probes-%s.csv" % a.variant), "w", encoding="utf-8") as f:
            f.write("start_s,end_s,ok\n")
            for s, e, ok in sorted(prober.snapshot()):
                f.write("%.3f,%.3f,%d\n" % (s - t_origin, e - t_origin, ok))
    return 0


if __name__ == "__main__":
    sys.exit(main())
