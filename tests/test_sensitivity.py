"""Replay used by scripts/sensitivity.py, on synthetic traces."""
import pytest

from scripts.sensitivity import parse_trace, replay
from src.daemon.engine import Engine

KEY = ["route", "Vrf_T1", "10.201.2.0/24"]
A = ["vxlan", "10.255.0.12", "aa", 5001]
B = ["vxlan", "10.255.0.13", "bb", 5001]
T0 = 293055.079603526  # a real monotonic timestamp: deadlines must survive float rounding


def line(t, expected=None, observed=None):
    return {"t": T0 + t, "expected": [[KEY, [expected]]] if expected else [],
            "observed": [[KEY, observed]] if observed else []}


def alert_times(lines, W, D, read_delay=0.0, resync=0.0):
    events = replay(parse_trace(lines), Engine(W, D, 3.0), read_delay, resync)
    return [(e["reason"], pytest.approx(e["t_mono"] - T0, abs=1e-4)) for e in events if e["kind"] == "ALERT"]


def test_deadline_alerts_between_and_after_trace_lines_follow_w_and_d():
    tamper_then_stall = [line(0, A, A), line(10, observed=B), line(20, observed=A), line(30, expected=B)]
    assert alert_times(tamper_then_stall, W=1, D=0.5) == [("wrong_value", 10.5), ("wrong_value", 31.5)]
    assert alert_times(tamper_then_stall, W=2, D=0.1) == [("wrong_value", 10.1), ("wrong_value", 32.1)]


def test_read_delay_lets_a_change_found_by_the_late_read_preempt_the_alert():
    blip = [line(0, A, A), line(10, observed=B), line(10.55, observed=A)]
    assert alert_times(blip, W=1, D=0.5) == [("wrong_value", 10.5)]
    assert alert_times(blip, W=1, D=0.5, read_delay=0.1) == []


def test_resync_finds_a_liveness_violation_that_changes_and_deadlines_miss():
    # Control flaps with 1.4 s halves and the key is never installed. Only around t = 5 does the
    # last 3 s hold no absent run of W = 1 s, and nothing changes there.
    flap = [line(0, expected=A)] + [{"t": T0 + 1.4 * i, "expected": [[KEY, [A] if i % 2 == 0 else None]],
                                     "observed": []} for i in range(1, 6)]
    assert alert_times(flap, W=1, D=0.5) == []
    assert alert_times(flap, W=1, D=0.5, resync=1.0) == [("liveness_empty", 5.0)]
