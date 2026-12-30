"""Decision logic of the DataPlaneGhost daemon (pure, time-injected, unit-testable).

For every forwarding key k the daemon knows the expected value set from BGP and the
value observed in the data plane (None = absent).

  H(k,t)  = union of all expected sets that were current at any instant in [t-W, t]
  mismatch: observed not in H(k,t)                       (history=True)
            observed not in expected_now                 (history=False, ablation)
  ALERT when a mismatch persists for >= D seconds (debounce).
  Liveness (E_empty): observed absent for >= T seconds while the control plane never
  stayed absent for a full window W -> ALERT even though H(k,t) contains "absent".
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, FrozenSet, List, Mapping, Optional, Tuple

ABSENT: FrozenSet = frozenset({None})


@dataclass
class _Key:
    log: Deque[Tuple[float, FrozenSet]] = field(default_factory=lambda: deque([(float("-inf"), ABSENT)]))
    observed: Optional[tuple] = None
    empty_since: Optional[float] = None
    bad_since: Optional[float] = None
    alerting: str = ""


class Engine:
    def __init__(self, window: float = 1.0, debounce: float = 0.5, t_empty: float = 3.0,
                 history: bool = True, liveness: bool = True, name: str = "full") -> None:
        self.window, self.debounce, self.t_empty = window, debounce, t_empty
        self.history, self.liveness, self.name = history, liveness, name
        self.keys: Dict[tuple, _Key] = {}

    # -- inputs ---------------------------------------------------------
    def step(self, expected: Mapping[tuple, FrozenSet], observed: Mapping[tuple, tuple], now: float) -> List[dict]:
        """Ingest a consistent snapshot taken at `now` and evaluate all keys."""
        for k in set(expected) | set(observed) | set(self.keys):
            st = self.keys.get(k)
            if st is None:
                st = self.keys[k] = _Key()
            exp = expected.get(k, ABSENT)
            if st.log[-1][1] != exp:
                st.log.append((now, exp))
            obs = observed.get(k)
            st.observed = obs
            if obs is None:
                if st.empty_since is None:
                    st.empty_since = now
            else:
                st.empty_since = None
        return self.evaluate(now)

    # -- decision -------------------------------------------------------
    def admissible(self, st: _Key, now: float) -> FrozenSet:
        if not self.history:
            return st.log[-1][1]
        start = now - self.window
        out = set(st.log[-1][1])
        entries = list(st.log)
        for (t0, val), (t1, _) in zip(entries, entries[1:]):
            if t1 > start:
                out |= val
        return frozenset(out)

    def _absent_too_long(self, st: _Key, start: float, now: float) -> bool:
        """True if the control plane was continuously absent for >= W somewhere in [start, now]."""
        entries = list(st.log)
        run_start = None
        for i, (t0, val) in enumerate(entries):
            t1 = entries[i + 1][0] if i + 1 < len(entries) else now
            if t1 <= start:
                continue
            if val == ABSENT:
                if run_start is None:
                    run_start = max(t0, start)
                if t1 - run_start >= self.window:
                    return True
            else:
                run_start = None
        return False

    def _liveness_violation(self, st: _Key, now: float) -> bool:
        if not self.liveness or st.empty_since is None or now - st.empty_since < self.t_empty:
            return False
        return not self._absent_too_long(st, now - self.t_empty, now)

    def evaluate(self, now: float) -> List[dict]:
        events: List[dict] = []
        dead = []
        horizon = now - max(self.window, self.t_empty)
        for k, st in self.keys.items():
            while len(st.log) > 1 and st.log[1][0] <= horizon:
                st.log.popleft()
            mismatch = st.observed not in self.admissible(st, now)
            reason = ""
            if mismatch:
                if st.bad_since is None:
                    st.bad_since = now
                if now - st.bad_since >= self.debounce:
                    reason = "missing" if st.observed is None else (
                        "orphan" if st.log[-1][1] == ABSENT else "wrong_value")
            else:
                st.bad_since = None
            if not reason and self._liveness_violation(st, now):
                reason = "liveness_empty"
            if reason and not st.alerting:
                st.alerting = reason
                events.append(self._record("ALERT", k, st, reason, now))
            elif not reason and st.alerting and not mismatch:
                st.alerting = ""
                events.append(self._record("CLEAR", k, st, "", now))
            if (not st.alerting and st.observed is None and len(st.log) == 1
                    and st.log[0][1] == ABSENT):
                dead.append(k)
        for k in dead:
            del self.keys[k]
        return events

    def _record(self, kind: str, k: tuple, st: _Key, reason: str, now: float) -> dict:
        return {
            "kind": kind,
            "engine": self.name,
            "t_mono": now,
            "key": list(k),
            "reason": reason,
            "expected": sorted((list(v) if v else None for v in st.log[-1][1]), key=repr),
            "observed": list(st.observed) if st.observed else None,
            "mismatch_since": st.bad_since,
        }

    def next_deadline(self, now: float) -> Optional[float]:
        """Earliest future time at which a decision could change without new input."""
        best: Optional[float] = None
        for st in self.keys.values():
            current_ok = st.observed in st.log[-1][1]
            candidates = []
            if st.bad_since is not None and not st.alerting:
                candidates.append(st.bad_since + self.debounce)
            if not current_ok and st.bad_since is None:
                candidates.append(st.log[-1][0] + self.window)
            if self.liveness and st.empty_since is not None and not st.alerting:
                if st.log[-1][1] != ABSENT or len(st.log) > 1:
                    candidates.append(st.empty_since + self.t_empty)
            for c in candidates:
                if c > now and (best is None or c < best):
                    best = c
        return best
