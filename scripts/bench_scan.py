#!/usr/bin/env python3
"""Benchmark SentinelX five-agent scan orchestration (before & after comparison).

Uses a real temporary SQLite file, a mocked VM/DB event dataset, and a mocked
Groq callable (zero real LLM calls, never touches the live database).

Prints per-node wall time, database time, LLM time, WebSocket message count,
and peak state JSON size.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.db.models import Scan, SecurityEvent, Server, ServerMetric
from app.ws.hub import dashboard_hub


async def _seed_db(session_factory, num_events: int = 200, num_metrics: int = 60) -> tuple[str, str]:
    now = datetime.utcnow()
    async with session_factory() as s:
        srv = Server(
            agent_id="bench-agent-1",
            hostname="bench-ubuntu",
            ip="192.0.2.10",
            os="Ubuntu 22.04",
            kernel="6.8.0",
            criticality="medium",
            last_heartbeat=now,
            last_event=now,
        )
        s.add(srv)
        await s.flush()

        # 6 SSH failures from allowlisted attacker IP to trigger full 5-agent path
        for i in range(6):
            s.add(SecurityEvent(
                event_id=f"bench-ssh-{i}",
                server_id=srv.id,
                type="ssh_auth_failure",
                timestamp=now - timedelta(seconds=60 - i * 5),
                source_ip="203.0.113.10",
                username="admin",
                fields={"source_port": 40000 + i},
                raw_message=f"Failed password for admin from 203.0.113.10 port {40000 + i} ssh2",
            ))

        # Remaining benign audit events
        for i in range(max(0, num_events - 6)):
            s.add(SecurityEvent(
                event_id=f"bench-audit-{i}",
                server_id=srv.id,
                type="audit_process_activity",
                timestamp=now - timedelta(seconds=max(1, (num_events - i))),
                fields={"exe": "/usr/bin/ls", "res": "success"},
                raw_message="type=SYSCALL exe=/usr/bin/ls",
            ))

        # Metrics + baseline
        for i in range(num_metrics + 35):
            s.add(ServerMetric(
                server_id=srv.id,
                timestamp=now - timedelta(seconds=(num_metrics + 35 - i) * 5),
                cpu=10.0 + (i % 5),
                memory=40.0 + (i % 3),
                disk=30.0,
                network={"upload_bytes_per_second": 500.0, "download_bytes_per_second": 1200.0},
                process_count=120,
            ))

        scan = Scan(
            server_id=srv.id,
            window_minutes=15,
            status="running",
            progress={"agents": []},
        )
        s.add(scan)
        await s.commit()
        return srv.id, scan.id


async def _mock_groq_call(model: str, sys_p: str, user_p: str) -> str:
    # Simulate realistic fast mock LLM latency (25ms)
    await asyncio.sleep(0.025)
    return json.dumps({
        "summary": "6 failed SSH login attempts from 203.0.113.10.",
        "attack_type": "ssh_brute_force",
        "mitre_techniques": ["T1110.001"],
        "timeline": [],
        "evidence_event_ids": ["bench-ssh-0", "bench-ssh-1", "bench-ssh-2", "bench-ssh-3", "bench-ssh-4", "bench-ssh-5"],
        "observed_facts": ["6 failed password attempts from 203.0.113.10"],
        "inferences": ["Likely brute-force attempt"],
        "unknowns": ["Attacker intent unknown"],
        "alternative_explanations": ["Misconfigured SSH client"],
        "impact": "Potential unauthorized SSH access",
        "severity": "high",
        "confidence": 85,
        "evidence_sufficient_for_response": True,
        "recommendation": "escalate_to_human",
        "recommendation_reason": "Bench test avoids waiting on approval interrupt.",
        "factual_claims": [
            {"type": "source_ip", "parameters": {"source_ip": "203.0.113.10"}, "event_ids": ["bench-ssh-0"]}
        ],
    })


async def run_benchmark(label: str = "RUN", runs: int = 3) -> dict:
    ws_messages: list[dict] = []

    async def capture_broadcast(msg: dict) -> None:
        ws_messages.append(msg)

    wall_times_ms: list[float] = []
    llm_times_ms: list[float] = []
    ws_counts: list[int] = []
    db_writes_counts: list[int] = []
    state_sizes: list[int] = []
    node_timings_acc: dict[str, list[float]] = {}

    for r in range(runs):
        ws_messages.clear()
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "bench.db"
            cp_file = Path(tmp) / "bench_cp.db"
            os.environ["LAB_ALLOWLIST_IPS"] = "203.0.113.10"
            os.environ["SENTINELX_CHECKPOINT_DB"] = str(cp_file)

            eng = create_async_engine(f"sqlite+aiosqlite:///{db_file}", future=True)
            async with eng.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            factory = async_sessionmaker(eng, expire_on_commit=False, class_=AsyncSession)
            server_id, scan_id = await _seed_db(factory)

            import app.orchestration.scan as scan_mod
            import app.agents.investigation as inv_mod

            orig_update = scan_mod.update_scan_record
            db_writes = {"n": 0}
            llm_ms = {"t": 0.0}

            async def timed_update(*args, **kwargs):
                db_writes["n"] += 1
                return await orig_update(*args, **kwargs)

            async def timed_investigate(*args, **kwargs):
                t0 = time.perf_counter()
                out = await orig_inv(
                    args[0],
                    config=kwargs.get("config"),
                    llm_callable=_mock_groq_call,
                    session=kwargs.get("session"),
                    server_id=kwargs.get("server_id"),
                )
                llm_ms["t"] += (time.perf_counter() - t0) * 1000.0
                return out

            orig_inv = getattr(scan_mod, "run_investigation", None) or inv_mod.investigate
            patches = [
                patch.object(scan_mod, "SessionLocal", factory),
                patch.object(scan_mod, "update_scan_record", timed_update),
                patch.object(dashboard_hub, "broadcast_dashboard", capture_broadcast),
                patch.object(scan_mod, "run_investigation", timed_investigate),
            ]
            # Also handle new graph calling app.agents.investigation.investigate directly
            if not hasattr(scan_mod, "run_investigation"):
                patches[3] = patch("app.agents.investigation_agent.investigate", timed_investigate)
            if hasattr(scan_mod, "CHECKPOINT_DB_PATH"):
                patches.append(patch.object(scan_mod, "CHECKPOINT_DB_PATH", str(cp_file)))

            t_start = time.perf_counter()
            bench_cp = None
            try:
                from contextlib import ExitStack
                with ExitStack() as stack:
                    for p in patches:
                        stack.enter_context(p)
                    import inspect
                    if "checkpointer" in inspect.signature(scan_mod.run_scan).parameters:
                        from app.orchestration.checkpointer import AsyncSqliteCheckpointer
                        bench_cp = AsyncSqliteCheckpointer(cp_file)
                        await scan_mod.run_scan(scan_id, checkpointer=bench_cp)
                    else:
                        await scan_mod.run_scan(scan_id)
            finally:
                if bench_cp is not None:
                    await bench_cp.aclose()
                    bench_cp = None
            total_ms = (time.perf_counter() - t_start) * 1000.0

            async with factory() as s:
                scan = await s.get(Scan, scan_id)
                prog = scan.progress if scan else {}
                prog_bytes = len(json.dumps(prog, default=str).encode("utf-8"))
                for ag in (prog.get("agents") or []):
                    name = str(ag.get("name"))
                    dur = ag.get("duration_ms")
                    if dur is None and ag.get("started_at") and ag.get("ended_at"):
                        try:
                            st = datetime.fromisoformat(ag["started_at"].replace("Z", "+00:00"))
                            en = datetime.fromisoformat(ag["ended_at"].replace("Z", "+00:00"))
                            dur = (en - st).total_seconds() * 1000.0
                        except Exception:
                            dur = None
                    if dur is not None:
                        node_timings_acc.setdefault(name, []).append(float(dur))

            wall_times_ms.append(total_ms)
            llm_times_ms.append(llm_ms["t"])
            ws_counts.append(len(ws_messages))
            db_writes_counts.append(db_writes["n"])
            state_sizes.append(prog_bytes)
            await eng.dispose()
            try:
                from app.orchestration import checkpointer as cp_mod
                if cp_mod._DEFAULT_SAVER is not None:
                    await cp_mod._DEFAULT_SAVER.aclose()
                    cp_mod._DEFAULT_SAVER = None
            except Exception:
                pass

    def avg(xs: list[float]) -> float:
        return round(sum(xs) / len(xs), 2) if xs else 0.0

    summary = {
        "label": label,
        "runs": runs,
        "avg_total_wall_ms": avg(wall_times_ms),
        "avg_llm_ms": avg(llm_times_ms),
        "avg_non_llm_ms": round(avg(wall_times_ms) - avg(llm_times_ms), 2),
        "avg_ws_messages": avg([float(x) for x in ws_counts]),
        "avg_scan_progress_writes": avg([float(x) for x in db_writes_counts]),
        "avg_scan_progress_bytes": avg([float(x) for x in state_sizes]),
        "avg_node_ms": {k: avg(v) for k, v in node_timings_acc.items()},
    }
    print(f"\n=== BENCHMARK [{label}] ({runs} runs, 200 events, 95 metrics, mocked Groq 25ms) ===")
    print(f"  Total wall time:       {summary['avg_total_wall_ms']} ms")
    print(f"  LLM time (mocked):     {summary['avg_llm_ms']} ms")
    print(f"  Non-LLM orchestration: {summary['avg_non_llm_ms']} ms")
    print(f"  WS messages emitted:   {summary['avg_ws_messages']}")
    print(f"  Scan.progress writes:  {summary['avg_scan_progress_writes']}")
    print(f"  Scan.progress size:    {summary['avg_scan_progress_bytes']} bytes")
    print(f"  Per-node avg (ms):     {summary['avg_node_ms']}")
    return summary


if __name__ == "__main__":
    lbl = sys.argv[1] if len(sys.argv) > 1 else "BASELINE"
    asyncio.run(run_benchmark(label=lbl, runs=3))
