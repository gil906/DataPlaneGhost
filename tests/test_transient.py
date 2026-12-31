"""Pure scoring functions of the short-lived fault experiment."""
import importlib.util
from pathlib import Path

import pytest

from benchmarks.v5.poller import next_slot
from benchmarks.v5.run_transient import judge

_spec = importlib.util.spec_from_file_location(
    "analyze_transient", Path(__file__).resolve().parents[1] / "scripts" / "analyze_transient.py")
at = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(at)

KEY = ["route", "Vrf_T1", "10.201.2.0/24"]
OTHER = ["route", "Vrf_T1", "10.201.3.0/24"]


def trial(positive=True):
    return {"positive": positive, "leaf": "leaf-frr1", "affected": [KEY], "t_healthy": 5.0,
            "t_inject": 10.0, "t_start": 10.0, "t_end": 11.0, "t_fixed": 11.05 if positive else 10.01,
            "t_window_end": 14.05}


def reads(*spans):
    """(cycle, start, done, keys) -> Reads, padded with clean reads before and after."""
    rows = [(0, 8.0, 8.1, [])] + list(spans) + [(99, 20.0, 20.1, [])]
    return at.Reads([{"cycle": c, "start": s, "done": d, "mismatch": k} for c, s, d, k in rows])


def alert(t, key=KEY, obs=None):
    return {"t_mono": t, "key": key, "t_obs": t if obs is None else obs}


def test_wilson_and_exact_mcnemar():
    lo, hi = at.wilson(10, 10)
    assert lo == pytest.approx(0.7225, abs=1e-3) and hi == pytest.approx(1.0)
    assert at.wilson(0, 0) == (None, None)
    assert at.mcnemar_exact(0, 5) == pytest.approx(0.0625)
    assert at.mcnemar_exact(3, 3) == 1.0
    assert at.mcnemar_exact(0, 0) == 1.0


def test_daemon_window_and_late_alerts():
    # raised after the fix, but from a read that started while the fault was still present
    inside = at.score_daemon(trial(), {"leaf-frr1": [alert(12.9, obs=11.0)]})
    assert inside["detected"] and inside["latency"] == pytest.approx(2.9) and not inside["late"]
    late = at.score_daemon(trial(), {"leaf-frr1": [alert(11.4, obs=11.2)]})
    assert not late["detected"] and late["late"]
    elsewhere = at.score_daemon(trial(), {"leaf-frr2": [alert(10.6)], "leaf-frr1": [alert(10.6, OTHER)]})
    assert not elsewhere["detected"]


def test_poller_needs_overlap_and_consecutive_confirmation():
    r = {"leaf-frr1": reads((1, 9.9, 10.2, [KEY]), (2, 10.9, 11.3, [KEY]), (3, 12.0, 12.2, [KEY]))}
    single, double = at.score_poller(trial(), r, 1), at.score_poller(trial(), r, 2)
    assert single["latency"] == pytest.approx(0.2) and double["latency"] == pytest.approx(1.3)
    # the read starting after t_fixed is outside the fault, and cycles 1 and 3 are not consecutive
    r = {"leaf-frr1": reads((1, 9.9, 10.2, [KEY]), (3, 10.9, 11.3, [KEY]), (4, 11.2, 11.4, [KEY]))}
    assert not at.score_poller(trial(), r, 2)["detected"]
    r = {"leaf-frr1": reads((1, 9.0, 9.9, [KEY]), (2, 11.2, 11.4, [KEY]))}
    assert not at.score_poller(trial(), r, 1)["detected"]


def test_stall_credit_ignores_stale_intent_reports_and_late_data_reads():
    stall = dict(trial(), category="fib_stall")
    row = {"cycle": 1, "start": 10.9, "t_data": 11.0, "done": 11.2, "mismatch": [KEY], "observed": [["vxlan"]]}
    pad = [{"cycle": 0, "start": 8.0, "done": 8.1, "mismatch": []},
           {"cycle": 99, "start": 20.0, "done": 20.1, "mismatch": []}]
    reads = lambda r: {"leaf-frr1": at.Reads([pad[0], r, pad[1]])}
    assert not at.score_poller(stall, reads(row), 1)["detected"]  # "unexpected route": stale intent
    assert at.score_poller(stall, reads(dict(row, observed=[None])), 1)["detected"]
    assert not at.score_poller(trial(), reads(dict(row, t_data=11.1)), 1)["detected"]  # data read after fix
    orphan = dict(alert(10.8), observed=["vxlan"])
    assert not at.score_daemon(stall, {"leaf-frr1": [orphan]})["detected"]


def test_control_false_alarms_and_gaps():
    r = {"leaf-frr1": reads((1, 10.0, 10.2, [OTHER]), (2, 13.9, 14.2, [KEY])),
         "leaf-frr2": reads((1, 10.0, 10.2, [OTHER]))}
    s = at.score_poller(trial(positive=False), r, 1)
    assert not s["detected"] and s["anywhere"] and not s["gap"]
    assert at.score_poller(trial(positive=False), {}, 1)["gap"]
    s = at.score_daemon(trial(positive=False), {"leaf-frr1": [alert(10.5)]})
    assert s["detected"] and s["anywhere"]


def test_paired_counts_skip_gaps():
    def score(ref, other, gap=False):
        return {"daemon:full": {"detected": ref, "gap": False}, "p": {"detected": other, "gap": gap}}
    out = at.paired([score(True, False)] * 6 + [score(True, True), score(False, True, gap=True)], "p")
    assert (out["pairs"], out["reference_only"], out["other_only"]) == (7, 6, 0)
    assert out["p_exact"] == pytest.approx(2 / 64)


def test_trial_validity_and_poll_schedule():
    assert judge(True, [[1.0, False], [2.1, True]], t_end=2.0) == ""
    assert "healed" in judge(True, [[1.0, False], [1.5, True]], t_end=2.0)
    assert "never" in judge(True, [[1.0, True]], t_end=2.0)
    assert "not restored" in judge(True, [[1.0, False]], t_end=2.0)
    assert next_slot(10.0, 2.0, 11.0) == (12.0, False)
    assert next_slot(10.0, 2.0, 13.5) == (13.5, True)
