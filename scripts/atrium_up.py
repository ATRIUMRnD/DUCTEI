#!/usr/bin/env python3
# Copyright (C) 2026 xingxerx
#
# Licensed under the Apache License 2.0. See the LICENSE file in the
# repository root for the full terms.

"""atrium_up: run the whole ecosystem as one app, from one command.

Boots every long-running room process against a single root directory
and one shared Qallow LMDB store, then keeps the loop closed:

    VEYN daemon (or injected cues) -> VEYN's DUCTEI channel
      -> ductei-qallow-relay [VEYN hop]  -> shared LMDB store
      -> `qallow propose` (this supervisor, from durable state only)
      -> limend spool -> limend (certifies, offline simulator by default)
      -> ductei-limen-relay -> ductei-qallow-relay [LIMEN hop] -> shared store

Processes supervised (all real binaries, all polling, none modified):
  limend                    python -m limen.limend <root>/spool
  ductei-limen-relay        <root>/spool           (state: <root>/ductei)
  ductei-qallow-relay       <root>/ductei -> <root>/limen-out   --store-dir <root>/store
  ductei-qallow-relay       <root>/veyn   -> <root>/veyn-out    --store-dir <root>/store
  veyn-core (optional)      --veyn-daemon: real daemon, mock adapter + OSC
                            9000, DUCTEI bridge logging to <root>/veyn/

The proposer runs in this process: it tails <root>/veyn/accepted.jsonl,
and for every `veyn.rem_event` envelope calls `qallow propose` until the
cue is persisted (persistence before proposal; a not-yet-ingested cue is
retried on the next tick, never skipped). Its cursor is persisted, so a
restarted supervisor never re-proposes -- and `qallow propose` is
idempotent by job id anyway.

Door mode (--door <atrium.toml>): instead of writing straight into
limend's spool, each cue becomes an atrium-os JobRequest
(`qallow propose --job-out --lamport`, job id = store key + the cue's
DUCTEI lamport, so two cues from one device are two jobs) and goes through
the job door (`atrium-os submit`): QHR pre-flight and signed chain, LIMEN
through the same spool, then the receipt into Qallow. Job files and
receipts land in <root>/state/door/. The [os] spool in that config must be
<root>/spool, the spool limend here consumes. Submits run in the
background (hidden on Windows) and their verdict and persist_state are
logged when they finish.

Cues:
  --inject          push one REM cue through the exact production
                    DucteiBridge path (ductei_bridge_smoke) at startup
  --osc-cue         send a watch-shaped /oneiro/watch OSC packet
                    (stage "REM") to the VEYN daemon's OSC port; needs
                    --veyn-daemon

Credentials: none are read or written here. limend takes LIMEN_QPU_TOKEN
from its own environment only; every proposal is `offline: true`.

Usage:
  python scripts/atrium_up.py --root <dir> --limen <LIMEN checkout> \
      --qallow-cli <qallow binary> [--veyn <VEYN checkout>] \
      [--veyn-daemon] [--inject] [--osc-cue] [--poll-ms 1000] [--once] \
      [--door <atrium.toml> [--atrium-os <atrium-os binary>]]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

REM_SCOPE = "veyn.rem_event"
EXE = ".exe" if os.name == "nt" else ""
# Door subprocesses never open a console window on Windows.
HIDDEN = {"creationflags": 0x08000000} if os.name == "nt" else {}
DOOR_EXIT = {0: "done", 1: "not submitted", 2: "needs approval", 3: "refused", 4: "failed"}


def log(msg: str) -> None:
    print(f"[atrium] {time.strftime('%H:%M:%S')} {msg}", flush=True)


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


# --- OSC (hand-encoded; the only Øneiro-shaped input VEYN needs) ----------
def _osc_str(s: str) -> bytes:
    b = s.encode() + b"\0"
    return b + b"\0" * ((4 - len(b) % 4) % 4)


def osc_watch_packet(heart_rate: float, stage: str, baseline_hr: float, elapsed_min: float,
                     cue_count: int, device_id: str) -> bytes:
    # /oneiro/watch: Float hr, String stage, Float baseline, Float elapsed, Int cue_count, String device
    return (_osc_str("/oneiro/watch") + _osc_str(",fsffis")
            + struct.pack(">f", heart_rate) + _osc_str(stage) + struct.pack(">f", baseline_hr)
            + struct.pack(">f", elapsed_min) + struct.pack(">i", cue_count) + _osc_str(device_id))


def send_osc_cue(port: int, device_id: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        # Two packets: a non-REM stage first so the second is a rising edge.
        s.sendto(osc_watch_packet(58.0, "N2", 60.0, 120.0, 0, device_id), ("127.0.0.1", port))
        time.sleep(0.2)
        s.sendto(osc_watch_packet(64.0, "REM", 60.0, 121.0, 1, device_id), ("127.0.0.1", port))
    log(f"OSC cue sent to udp/{port}: /oneiro/watch stage N2 -> REM ({device_id})")


# --- Door (atrium-os) ---------------------------------------------------------
def door_job_file(jobs_dir: Path, key: str, lamport: int) -> Path:
    """Where `qallow propose --job-out` writes the job for one cue. Same key and
    lamport, same file, so a re-proposal after a restart finds it."""
    return jobs_dir / f"{hashlib.sha256(key.encode()).hexdigest()[:16]}-{lamport}.json"


def receipt_output(rc: dict) -> dict:
    """The lane's output inside a done receipt (status_json is {"status": "done", "detail": "<json>"})."""
    try:
        st = json.loads(rc.get("status_json") or "{}")
        out = json.loads(st["detail"]) if st.get("status") == "done" else {}
    except (AttributeError, KeyError, TypeError, ValueError):
        return {}
    return out if isinstance(out, dict) else {}


def summarize_receipt(rc: dict) -> str:
    """One log line from an atrium-os JobReceipt."""
    parts = [f"verdict {rc.get('verdict')}", f"persist_state {rc.get('persist_state')}",
             f"tier {rc.get('tier')}", f"lane {rc.get('lane')}"]
    if rc.get("backend"):
        parts.append(f"backend {rc['backend']}")
    out = receipt_output(rc)
    if out.get("cached_from"):
        parts.append(f"cache hit from {out['cached_from']}")
    for why in ("reason", "persist_reason"):
        if rc.get(why):
            parts.append(f"{why}: {rc[why]}")
    return ", ".join(parts)


class Door:
    """Hands job files to `atrium-os submit` in the background and reports each receipt."""

    def __init__(self, atrium_os: Path, config: Path, state_dir: Path):
        self.atrium_os, self.config = atrium_os, config
        self.jobs = state_dir / "door" / "jobs"
        self.receipts = state_dir / "door" / "receipts"
        self.jobs.mkdir(parents=True, exist_ok=True)
        self.receipts.mkdir(parents=True, exist_ok=True)
        self.inflight: list[tuple[str, Path, subprocess.Popen]] = []
        self.finished: list[dict] = []

    def submit(self, job: Path) -> str:
        job_id = json.loads(job.read_text())["id"]
        out = self.receipts / f"{job_id}.json"
        p = subprocess.Popen([str(self.atrium_os), "submit", str(self.config), str(job), "--out", str(out)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **HIDDEN)
        self.inflight.append((job_id, out, p))
        log(f"door: submitted {job_id}")
        return job_id

    def reap(self, wait_s: float = 0.0) -> None:
        """Log every submit that has finished; with wait_s, wait that long for the rest."""
        until = time.monotonic() + wait_s
        while True:
            still = []
            for job_id, out, p in self.inflight:
                if p.poll() is None:
                    still.append((job_id, out, p))
                    continue
                stdout, stderr = p.communicate()
                rc = None
                if out.exists():
                    rc = json.loads(out.read_text())
                elif stdout.strip().startswith("{"):
                    rc = json.loads(stdout)
                what = DOOR_EXIT.get(p.returncode, f"exit {p.returncode}")
                if rc is None:
                    log(f"door: {job_id} {what}, no receipt: {stderr.strip() or stdout.strip()}")
                else:
                    log(f"door: {job_id} {what}: {summarize_receipt(rc)}")
                self.finished.append({"job_id": job_id, "exit": p.returncode, "receipt": rc})
            self.inflight = still
            if not self.inflight or time.monotonic() >= until:
                return
            time.sleep(0.1)


# --- Proposer ---------------------------------------------------------------
class Proposer:
    def __init__(self, qallow: Path, store: Path, spool: Path, veyn_log: Path, state_dir: Path,
                 max_online: int = 0, door: Door | None = None):
        self.qallow, self.store, self.spool, self.veyn_log = qallow, store, spool, veyn_log
        self.door = door
        self.cursor_file = state_dir / "propose-cursor"
        self.cursor = int(self.cursor_file.read_text().strip()) if self.cursor_file.exists() else 0
        self.retry: dict[str, int] = {}
        # Hardware spend cap: at most max_online cues are proposed with
        # --online over the life of this root (persisted, so a restart
        # never resets it). Everything past the cap stays offline.
        self.max_online = max_online
        self.online_file = state_dir / "online-used"
        self.online_used = int(self.online_file.read_text().strip()) if self.online_file.exists() else 0
        # Byte offset of entry number `cursor` in the log; found on the first tick.
        self._off: int | None = None

    def _new_entries(self):
        """Yield (end_offset, entry) for each entry from `cursor` on.

        Reads only the bytes appended since the last tick. The log is
        append-only and grows without bound, so parsing all of it every
        tick cost more the longer the loop ran.
        """
        if not self.veyn_log.exists():
            return
        with self.veyn_log.open("rb") as f:
            if self._off is None or self._off > os.fstat(f.fileno()).st_size:
                # First tick, or the log was replaced: walk to the cursor once.
                off, seen = 0, 0
                while seen < self.cursor:
                    line = f.readline()
                    if not line.endswith(b"\n"):
                        break
                    off = f.tell()
                    if line.strip():
                        seen += 1
                if seen < self.cursor:
                    return  # log is shorter than the cursor: nothing new yet
                self._off = off
            f.seek(self._off)
            while True:
                line = f.readline()
                if not line.endswith(b"\n"):
                    return  # end of file, or a line still being written
                end = f.tell()
                if line.strip():
                    yield end, json.loads(line)

    def tick(self) -> None:
        for end, e in self._new_entries():
            if e.get("scopes") == [REM_SCOPE]:
                key = f"{REM_SCOPE}|{e['key']}"
                online = self.online_used < self.max_online
                cmd = [str(self.qallow), "propose", str(self.store), key, str(self.spool)]
                job = None
                if self.door is not None:
                    # One job per cue: the envelope's lamport makes repeat cues from one device distinct.
                    job = door_job_file(self.door.jobs, key, int(e["lamport"]))
                    cmd += [f"--job-out={job}", f"--lamport={int(e['lamport'])}"]
                if online:
                    cmd.append("--online")
                r = subprocess.run(cmd, capture_output=True, text=True, **(HIDDEN if self.door else {}))
                if r.returncode == 0 and online and r.stdout.startswith(("proposed:", "job:")):
                    self.online_used += 1
                    self.online_file.write_text(str(self.online_used))
                    log(f"hardware proposal {self.online_used}/{self.max_online} (limend env holds the token)")
                if r.returncode != 0:
                    # Not persisted yet (VEYN hop still in flight): retry next tick, keep the cursor here.
                    n = self.retry.get(key, 0) + 1
                    self.retry[key] = n
                    if n in (1, 10, 100):
                        log(f"propose deferred ({n}x): {r.stderr.strip() or r.stdout.strip()}")
                    return
                log(r.stdout.strip())
                if job is not None and r.stdout.startswith("job:"):
                    self.door.submit(job)
            self.cursor += 1
            self._off = end
            self.cursor_file.write_text(str(self.cursor))


def door_spool(config: Path) -> Path | None:
    """The [os] spool of a door config, or None when it cannot be read here."""
    try:
        import tomllib
    except ImportError:
        return None
    try:
        os_table = tomllib.loads(config.read_text(encoding="utf-8-sig")).get("os", {})
    except (OSError, ValueError):
        return None
    return Path(os_table["spool"]) if "spool" in os_table else None


# --- Supervisor ------------------------------------------------------------
class Supervisor:
    def __init__(self) -> None:
        self.procs: list[tuple[str, subprocess.Popen]] = []
        self.reported: set[str] = set()

    def start(self, name: str, cmd: list[str], **kw) -> None:
        p = subprocess.Popen([str(c) for c in cmd], **kw)
        self.procs.append((name, p))
        log(f"started {name} (pid {p.pid})")

    def check(self) -> None:
        for name, p in self.procs:
            rc = p.poll()
            if rc is not None and name not in self.reported:
                self.reported.add(name)
                log(f"{name} exited with {rc} -- witnessed, not restarted punitively; stop with Ctrl+C and inspect")

    def stop(self) -> None:
        for name, p in reversed(self.procs):
            if p.poll() is None:
                p.terminate()
        for name, p in reversed(self.procs):
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
            log(f"stopped {name}")


def write_veyn_config(root: Path, osc_port: int, api_port: int) -> Path:
    cfg = root / "veyn.toml"
    cfg.write_text(f"""# generated by atrium_up.py -- one-app run
[server]
port = {api_port}

[security]
require_auth = true
token_path = "{(root / 'veyn' / 'token').as_posix()}"
audit_log_path = "{(root / 'veyn' / 'audit.log').as_posix()}"

[adapters]
mock = true
eeg = true
osc_port = {osc_port}

[logging]
level = "info"
jsonl_path = "{(root / 'veyn' / 'veyn-events.jsonl').as_posix()}"
db_path = "{(root / 'veyn' / 'veyn.db').as_posix()}"

[ductei]
enabled = true
log_path = "{(root / 'veyn' / 'accepted.jsonl').as_posix()}"
reject_log_path = "{(root / 'veyn' / 'rejected.jsonl').as_posix()}"

[evolve]
enabled = false
""")
    return cfg


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, required=True, help="state root for this one-app instance")
    ap.add_argument("--limen", type=Path, required=True, help="LIMEN checkout (limen importable)")
    ap.add_argument("--qallow-cli", type=Path, required=True)
    ap.add_argument("--veyn", type=Path, default=None, help="VEYN checkout (for --veyn-daemon / --inject)")
    ap.add_argument("--relay", type=Path, default=None)
    ap.add_argument("--qallow-relay", type=Path, default=None)
    ap.add_argument("--veyn-daemon", action="store_true", help="boot the real veyn-core daemon")
    ap.add_argument("--inject", action="store_true", help="push one REM cue through DucteiBridge at startup")
    ap.add_argument("--osc-cue", action="store_true", help="send an /oneiro/watch REM cue over OSC after boot")
    ap.add_argument("--osc-port", type=int, default=9000)
    ap.add_argument("--veyn-port", type=int, default=7700)
    ap.add_argument("--poll-ms", type=int, default=1000)
    ap.add_argument("--once", action="store_true", help="run every hop once in order, then exit (no daemons)")
    ap.add_argument("--online", action="store_true",
                    help="propose REM cues with offline:false so limend may route to real hardware "
                         "(token from limend's env only); capped by --max-online-jobs")
    ap.add_argument("--max-online-jobs", type=int, default=1,
                    help="hardware proposals allowed for this --root, persisted across restarts (default 1)")
    ap.add_argument("--door", type=Path, default=None,
                    help="atrium.toml with an [os] table: route every cue through the atrium-os job door")
    ap.add_argument("--atrium-os", type=Path, default=None,
                    help="atrium-os binary for --door (default: this checkout's target/debug)")
    args = ap.parse_args()

    ductei_root = Path(__file__).resolve().parent.parent
    relay = args.relay or ductei_root / "target" / "debug" / f"ductei-limen-relay{EXE}"
    qrelay = args.qallow_relay or ductei_root / "target" / "debug" / f"ductei-qallow-relay{EXE}"
    atrium_os = args.atrium_os or ductei_root / "target" / "debug" / f"atrium-os{EXE}"
    needed = [relay, qrelay, args.qallow_cli] + ([atrium_os, args.door] if args.door else [])
    for b in needed:
        if not Path(b).exists():
            print(f"missing binary or file: {b}")
            return 2

    root = args.root.resolve()
    spool, veyn, store = root / "spool", root / "veyn", root / "store"
    limen_ductei, limen_out, veyn_out = root / "ductei", root / "limen-out", root / "veyn-out"
    for d in ("pending", "done", "certs", "failed"):
        (spool / d).mkdir(parents=True, exist_ok=True)
    for d in (veyn, store, root / "state"):
        d.mkdir(parents=True, exist_ok=True)
    log(f"root={root}")
    log(f"shared store={store}")

    door = None
    if args.door:
        ds = door_spool(args.door)
        # The door's QPU lane writes into its own [os] spool; limend here only reads <root>/spool.
        if ds is not None and ds.resolve() != spool:
            print(f"--door: [os] spool in {args.door} is {ds}, but this root's limend consumes {spool}; nothing started")
            return 2
        door = Door(atrium_os, args.door, root / "state")
        log(f"door mode: cues go through {atrium_os.name} submit {args.door}")

    smoke_bin = None
    if args.inject or args.veyn_daemon:
        if args.veyn is None:
            print("--inject / --veyn-daemon need --veyn <VEYN checkout>")
            return 2
        smoke_bin = args.veyn / "target" / "debug" / "examples" / f"ductei_bridge_smoke{EXE}"

    def inject_cue(device: str) -> None:
        assert smoke_bin is not None
        if not smoke_bin.exists():
            subprocess.run(["cargo", "build", "-p", "veyn-core", "--example", "ductei_bridge_smoke"],
                           check=True, cwd=args.veyn)
        f = veyn / "inject.json"
        f.write_text(json.dumps([{"device_id": device, "source": "watch", "metric": "rem_detected",
                                  "value": 1.0, "unit": "bool", "ts": int(time.time() * 1000)}]))
        subprocess.run([str(smoke_bin), str(veyn / "accepted.jsonl"), str(veyn / "rejected.jsonl"), str(f)], check=True)
        log(f"injected REM cue from {device} through DucteiBridge")

    max_online = args.max_online_jobs if args.online else 0
    if args.online:
        has_token = os.environ.get("LIMEN_QPU_TOKEN") or os.environ.get("IBM_QUANTUM_TOKEN")
        has_crn = os.environ.get("LIMEN_QPU_INSTANCE") or os.environ.get("IBM_QUANTUM_CRN")
        if not (has_token and has_crn):
            print("--online needs LIMEN_QPU_TOKEN and LIMEN_QPU_INSTANCE in this shell's env; nothing started")
            return 2
        log(f"online mode: up to {max_online} hardware proposal(s) for this root, rest offline")
    proposer = Proposer(args.qallow_cli, store, spool, veyn / "accepted.jsonl", root / "state",
                        max_online=max_online, door=door)
    limend_env = dict(os.environ)

    if args.once:
        if args.inject:
            inject_cue("oneiro-watch-once")
        subprocess.run([str(qrelay), str(veyn), str(veyn_out), "--once", "--qallow-cli", str(args.qallow_cli),
                        "--store-dir", str(store)], check=True)
        proposer.tick()
        if door is not None:
            # A door submit waits on limend, and limend --once exits on an empty spool: let each
            # submit spool its request (or finish from the cache) before limend takes one pass.
            t = time.monotonic()
            while door.inflight and time.monotonic() - t < 15 and not any(spool.joinpath("pending").glob("*.json")):
                door.reap()
                time.sleep(0.05)
        subprocess.run([sys.executable, "-m", "limen.limend", str(spool), "--once"], check=True,
                       cwd=args.limen, env=limend_env)
        if door is not None:
            door.reap(wait_s=150)
            for job_id, _, p in door.inflight:
                log(f"door: {job_id} still running after the pass; stopping it")
                p.kill()
        subprocess.run([str(relay), str(spool), "--once"], check=True)
        subprocess.run([str(qrelay), str(limen_ductei), str(limen_out), "--once", "--qallow-cli", str(args.qallow_cli),
                        "--store-dir", str(store)], check=True)
        certs = sorted(p.stem for p in (spool / "certs" / "sent").glob("*.json"))
        log(f"one pass complete; certified jobs in store: {certs}")
        return 0

    sup = Supervisor()
    poll = str(args.poll_ms)
    try:
        sup.start("limend", [sys.executable, "-m", "limen.limend", spool, "--poll-interval", str(args.poll_ms / 1000)],
                  cwd=args.limen, env=limend_env)
        sup.start("ductei-limen-relay", [relay, spool, "--poll-interval-ms", poll])
        sup.start("ductei-qallow-relay[limen]", [qrelay, limen_ductei, limen_out, "--poll-interval-ms", poll,
                                                "--qallow-cli", args.qallow_cli, "--store-dir", store])
        sup.start("ductei-qallow-relay[veyn]", [qrelay, veyn, veyn_out, "--poll-interval-ms", poll,
                                               "--qallow-cli", args.qallow_cli, "--store-dir", store])
        if args.veyn_daemon:
            veyn_bin = args.veyn / "target" / "debug" / f"veyn-core{EXE}"
            if not veyn_bin.exists():
                subprocess.run(["cargo", "build", "-p", "veyn-core"], check=True, cwd=args.veyn)
            cfg = write_veyn_config(root, args.osc_port, args.veyn_port)
            env = dict(os.environ, VEYN_NO_BROWSER="1")
            sup.start("veyn-core", [veyn_bin, "--config", cfg], cwd=args.veyn, env=env)
            time.sleep(2.0)
        if args.inject:
            inject_cue("oneiro-watch-injected")
        if args.osc_cue:
            if not args.veyn_daemon:
                log("--osc-cue ignored: needs --veyn-daemon")
            else:
                send_osc_cue(args.osc_port, "oneiro-watch-osc")

        log("loop running -- Ctrl+C to stop")
        seen_certs: set[str] = set()
        while True:
            proposer.tick()
            if door is not None:
                door.reap()
            for c in (spool / "certs" / "sent").glob("*.json"):
                if c.stem not in seen_certs:
                    seen_certs.add(c.stem)
                    log(f"certificate landed for {c.stem}")
            sup.check()
            time.sleep(args.poll_ms / 1000)
    except KeyboardInterrupt:
        log("shutting down")
    finally:
        if door is not None:
            door.reap(wait_s=5)
            for job_id, _, p in door.inflight:
                log(f"door: {job_id} still in flight at shutdown; its receipt stays in the QHR chain")
                p.terminate()
        sup.stop()
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal.default_int_handler)
    sys.exit(main())
