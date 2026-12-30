# RESULTS

Every number below comes from raw files in `results/`; `python scripts/analyze.py`
regenerates the summaries in `results/summary/` (no hard-coded results).

**Setup.** 4 spines, 4 FRR 10.7.1 leaves, 4 SONiC-vs leaves (202611 build 1291244,
`syncd -s`), 8 hosts, 4 tenant VRFs, on one shared production server (i7-7700T,
8 threads, 45 GiB). Daemon (`src/`) and fault harness: commit `c29436e`, unchanged
since. Details: `results/environment.json`. SONiC-vs has no real ASIC: "ASIC"
means what `ASIC_DB` holds.

## Read this first: what the data does NOT support

1. **No recall advantage over polling.** Every injected fault persisted to the end
   of its window, and a 10 s snapshot poller found all 280 too. Only latency
   differs, and the poller's median is about half its period by construction.
2. **No false-positive advantage over polling with confirmation on faults.** The
   single-snapshot poller alerted in 5/160 event-driven negatives (daemon 0/160),
   but requiring **2 consecutive polls also gives 0/160** (at about one more
   period, ~+10 s; that latency was not measured).
3. **The history window H(k,t) and the liveness rule showed no benefit in the
   fault and churn experiments**; the history window only **added about 1 s** of
   latency on control-driven faults. The one exception is the small flap test
   (section 5): at a 0.4 s flap period they matter.
4. **The overhead is high and grows quickly with table size**: about 2.2 CPU cores
   at idle with 2,000 extra prefixes (section 8).

## 1. Fault injection (580 trials; 20 positive + 20 negative per class)

Raw: `results/faults/{trials.jsonl, daemon/*.alerts.jsonl, poller.jsonl}`.
Command: `python -m benchmarks.v5.run_faults --out results/faults --trials 20 --seed 1 --daemon-arg=--trace`.
0 trials excluded or unconfirmed. Every fault was confirmed by an independent
check (iproute2 / Redis / bgpd); tamper faults were still in place at window end
(240/240).

| Detector | Detected | Event-driven negatives with alert | No-op negatives with alert | Pooled median / p95 / max (s) |
|---|---|---|---|---|
| daemon full | 280/280 [0.986, 1] | 0/160 [0, 0.023] | 0/140 | 2.01 / 3.29 / 3.36 |
| daemon, no history | 280/280 | 0/160 | 0/140 | 0.96 / 3.20 / 3.36 |
| daemon, no liveness | identical to full | | | |
| 10 s poller | 280/280 | 5/160 [0.013, 0.071] | 0/140 | 4.95 / 9.67 / 11.21 |

"No-op" negatives (six tamper classes and the self-healed deletion) change nothing
the daemon can see (0/140 windows had a traced state change, against 160/160 for
event-driven ones), so only the event-driven column says anything about false
positives. Wilson intervals treat scripted trials as independent, so they are
optimistic. The daemon raised no alert outside the positive windows.

Latency is measured **from the start of the injection command**, so it includes
command execution and protocol delay. Quote it per class:

| Class | Kind of fault | full median / max (s) | no history median (s) | poller median (s) |
|---|---|---|---|---|
| frr_blackhole | artificial tamper | 0.75 / 0.78 | 0.75 | 4.39 |
| frr_nexthop_rewrite | artificial tamper | 0.73 / 0.77 | 0.73 | 6.82 |
| frr_fdb_rewrite | artificial tamper | 0.74 / 0.78 | 0.74 | 4.24 |
| frr_rmac_rewrite | artificial tamper | 0.73 / 0.82 | 0.73 | 4.15 |
| frr_partial_ecmp | artificial tamper | 0.73 / 0.77 | 0.73 | 4.21 |
| frr_vrf_leak | artificial tamper | 0.74 / 0.77 | 0.74 | 5.75 |
| frr_stall_advertise | zebra SIGSTOP | 2.30 / 2.45 | 1.22 | 5.00 |
| frr_stall_withdraw | zebra SIGSTOP | 2.29 / 2.40 | 1.19 | 5.63 |
| frr_stall_move | zebra SIGSTOP | 2.33 / 2.43 | 1.20 | 4.64 |
| sonic_stall_advertise | orchagent SIGSTOP | 2.04 / 2.14 | 1.00 | 5.25 |
| sonic_stall_withdraw | orchagent SIGSTOP | 2.04 / 2.12 | 1.00 | 2.83 |
| sonic_sai_route | SAI TABLE_FULL (LD_PRELOAD) | 2.08 / 2.13 | 1.02 | 3.90 |
| sonic_sai_fdb | SAI TABLE_FULL (LD_PRELOAD) | 2.01 / 2.06 | 0.95 | 4.61 |
| sonic_sai_nhg | one SAI member-create failure + BGP flap | 3.31 / 3.36 | 3.24 | 6.59 |

`sonic_sai_nhg` latency is mostly BGP session re-establishment. The injectors
never pass anything to the detector. Recall covers **persistent faults in these
14 classes only**, chosen by us and limited to state the daemon reads.

## 2. Churn without faults (897 actions, 96 session restores, 19.5 min)

Raw: `results/churn/`. Command: `python -m benchmarks.v5.run_churn --out results/churn --events 900 --seed 3`.
All 897 actions (type-5 advertise/withdraw/move, MAC add/delete/move, leaf-spine
BGP flaps) visibly changed the daemon's expected state.

| Detector | Alert episodes | Of which FDB | route / underlay / neighbour |
|---|---|---|---|
| daemon (all three variants) | 71 (65 distinct keys) | 71 | 0 |
| poller, single snapshot | 132 | 91 | 25 / 14 / 2 |
| poller, 2 consecutive polls | 70 | 70 | 0 |

* **The 71 alerts are real mismatches, not noise.** All are leftover FDB entries
  (cause and effect in section 6; 65/65 keys checked; at check time the first alert
  was still active for 38, and had cleared for 27, of which 22 had no entry left
  and 5 still had the same leftover entries; `results/churn/alert_checks.json`).
  BGP intends no such entry. The traffic test in section 6 reproduces the state and
  shows it can drop traffic; it did not test each churn alert individually.
* The daemon's debounce suppressed the transient route/underlay/neighbour
  mismatches the single-snapshot poller reported; 2-poll confirmation does the same.
* 43 leftover keys were deleted afterwards (`results/churn/cleanup.json`), evidence
  saved first (`results/churn/stale_fdb_evidence/`).

## 3. Convergence and overhead (daemon off vs on, randomised blocks)

Raw: `results/convergence/{samples.jsonl, resources.jsonl}`.
Command: `python -m benchmarks.v5.run_convergence --out results/convergence --blocks 10 --events 20 --idle 30`.
10 blocks and 400 events per condition, 5600 observations, 0 missing, 0 negative.
Latency = observer FIB change minus origin FIB change (user-space timestamps).

| FIB | op | off median / p95 (ms) | on median / p95 (ms) | median difference, block-bootstrap 95% CI |
|---|---|---|---|---|
| Linux | advertise | 214.6 / 216.6 | 219.4 / 242.8 | +4.7 ms [3.5, 6.5] (+2.2%) |
| Linux | withdraw | 214.3 / 216.1 | 218.8 / 244.8 | +4.5 ms [3.2, 6.9] (+2.1%) |
| ASIC_DB | advertise | 219.2 / 221.2 | 221.4 / 237.9 | +2.2 ms [1.1, 6.3] (+1.0%) |
| ASIC_DB | withdraw | 218.1 / 219.9 | 220.0 / 242.7 | +2.0 ms [1.0, 5.7] (+0.9%) |

The daemon measurably slows convergence, most in the tail (p95 +8 to +13%).

| Phase | daemon | bgpd CPU, 8 leaves (% of one core) | 8 sidecars CPU (% of one core) | sidecar RSS, sum (MiB) |
|---|---|---|---|---|
| idle (5 x 30 s) | off | 0.5 | - | - |
| idle (5 x 30 s) | on | 9.8 | 28.7 | 546 |
| route churn | off | 1.7 | - | - |
| route churn | on | 44.1 | 132.5 | 569 |

This overhead is **not negligible**: querying `bgpd` over vty and re-reading full
tables in Python is expensive (about one eighth of the totals per leaf).

## 4. System behaviours observed (not detector advantages)

* zebra reinstalls externally deleted BGP routes and nexthop objects within about
  10 ms (seen with `ip monitor` in a pilot), so "silent FIB deletion" is not a
  persistent fault. 20/20 self-heal trials raised no alert.
* Any kernel route on a BGP prefix, even with metric 1000, made zebra withdraw its
  own route (seen in a pilot).
* **SONiC-vs orchagent after one NHG member-create failure:** in 20/20 trials one
  VTEP route stayed on a single next hop (`results/summary/nhg_stuck.csv`), and the
  3-member group was left behind: 22 unreferenced 3-member groups = the 20 scored
  plus 2 pilot injections on the same deployment (plus 1 empty group, origin
  unknown; `results/nhg_leak_snapshot.json`). Upstream `routeorch.cpp`
  `addNextHopGroup` returns on this path with a "TODO: do we need to clean up?"
  comment. A pilot with *persistent* failures leaked 512 groups and stopped creating
  new ones (not preserved in `results/`; do not cite without a rerun).

## 5. Flap (one prefix flapped for 10 s; 10 trials per cell, small)

Raw: `results/flap/`. Command: `python -m benchmarks.v5.run_flap --out results/flap --trials 10 --periods 0.4,1.0,3.0`.
60/60 trials valid. "Healthy" = trials with any (false) alert; "SAI failure" =
trials where the permanently missing ASIC route was reported.

| Period | Condition | full | no history | no liveness | poller |
|---|---|---|---|---|---|
| 0.4 s | healthy (false alarms) | 0/10 | **10/10** | 0/10 | 10/10 |
| 0.4 s | SAI failure (detected) | 10/10 | 10/10 | **0/10** | 8/10 |
| 1.0 s | healthy | 0/10 | 0/10 | 0/10 | 4/10 |
| 1.0 s | SAI failure | 10/10 | 10/10 | 0/10 | 7/10 |
| 3.0 s | healthy | 0/10 | 0/10 | 0/10 | 0/10 |
| 3.0 s | SAI failure | 8/10 | 10/10 | 0/10 | 4/10 |

* Fast flapping (0.4 s): without the history window every healthy trial raised a
  false alarm, so its "detections" there mean nothing. With it, false alarms vanish
  but the missing route is then hidden unless the liveness rule is on. Only the
  full combination both stayed quiet and detected.
* At 1.0 s and 3.0 s, removing the history window caused no false alarms and it
  detected as well or better (3.0 s: 10/10 against 8/10).
* At 3.0 s the absences (1.5 s) exceed W, so the liveness condition holds only at
  some instants (window edges); detection there is not guaranteed.

## 6. Cause of the leftover FDB entries

Raw: `results/stale_fdb_repro.json` (leaf-frr4, `scripts/repro_stale_fdb.py --reps 5`).

| Scenario | Leftover VXLAN entry after the MAC is gone | VXLAN delete event seen |
|---|---|---|
| MAC remote, then moves to this leaf, then removed | 5/5 | 0/5 |
| MAC only ever remote, then removed (control) | 0/5 | 5/5 |

When a MAC moves from remote to local, FRR 10.7.1 / Linux kept the VXLAN `self`
entry to the old VTEP and the `vlan 1` bridge entry (present in 5/5 **before** any
removal command ran); they stayed after the local MAC disappeared. We have not
checked other FRR versions or VLAN-aware bridges and do not claim a new upstream
bug: similar leftover remote entries are reported in FRRouting/frr issues 13973
and 21473.

**The leftover entry does affect forwarding.** The MAC reappears silently behind
leaf 3 and a host behind leaf 4 sends it 20 unicast frames per run
(`scripts/stale_fdb_traffic.py`, 10 runs per case;
`results/stale_fdb_traffic.json`):

| How the MAC left leaf 4 | Delivered, entry present | Delivered, entry deleted |
|---|---|---|
| Local entry deleted by command | 0/200 (all sent to the old VTEP only) | 200/200 |
| Local entry aged out (30 s ageing) | 0/200 (all sent to the old VTEP only) | 200/200 |
| Control: removed while still remote (no entry left) | 200/200 | 200/200 |

The loss ended when the silent host sent one ARP request: 0/100 frames before,
100/100 after (`scripts/stale_fdb_recovery.py`, 5 runs).

## 7. Upstream bug B3: runtime replay (not a reproduction on a pre-fix image)

Raw: `results/b3/`. Command: `python -m benchmarks.v5.run_b3 --out results/b3 --trials 20 --seed 2`.
The pre-fix line `fpm use-next-hop-groups` (sonic-buildimage#21034) is re-applied
on the fixed image, then a new prefix is advertised. In 20/20 positive trials the
new route was absent from APPL_DB and ASIC_DB at the 2 s independent check, and
the daemon's `missing` alert stayed up until the line was removed. In 20/20
negatives (correct line) the route was right.
Daemon full 20/20 detected (median 2.04 s), no history 20/20 (1.00 s), poller
20/20 (5.57 s); 0/20 negatives alerted for all.

In positive trials the daemon also alerted on 52 other overlay routes of the same
leaf (none on other leaves), observing non-tunnel next hops. One separate ASIC_DB
read on leaf-sonic1 agrees (`scripts/check_b3_blast_radius.py`,
`results/b3/blast_radius_check.json`): tunnel next hops went 52 -> 0 with the line
and back to 52 after removing it. Two things differed in that one-off check:

* the new prefix **did** reach ASIC_DB (as a plain IP next hop), so "route absent"
  is not the only symptom;
* after removing the line and withdrawing the prefix back to back, the prefix
  stayed in APPL_DB/ASIC_DB about 50 s later although FRR no longer had it
  (`results/b3/blast_radius_residue.json`; no DEL logged). Cause not investigated;
  the daemon was not running, so this says nothing about detecting it.

## 8. Scale (one run per size, same 8 leaves)

Raw: `results/scale/{scale.jsonl, scale_faults.jsonl, n*/daemon/}`.
Command: `python -m benchmarks.v5.run_scale --out results/scale --sizes 0,500,2000 --faults 10 --idle 30`.
One FRR leaf advertises N extra /32 type-5 prefixes; all observers held all N
before measuring. CPU and RSS are the sum of the 8 sidecars over a 30 s idle
window. Cells with two values are FRR (kernel) / SONiC (ASIC_DB).

| Extra prefixes | Mean keys per leaf | Idle CPU (% of one core) | RSS (MiB) | Mean evaluation (ms) | Faults detected | Median latency (s) | Max latency (s) |
|---|---|---|---|---|---|---|---|
| 0 | 191 / 135 | 33.8 | 546 | 124 / 46 | 10/10, 10/10 | 0.77 / 2.02 | 0.91 / 2.09 |
| 500 | 566 / 635 | 63.0 | 630 | 262 / 133 | 10/10, 10/10 | 1.01 / 2.34 | 1.10 / 2.42 |
| 2000 | 1691 / 2135 | 224.7 | 833 | 816 / 449 | 10/10, 10/10 | 1.76 / 3.77 | 2.39 / 4.17 |

Faults are a kernel blackhole tamper (FRR) and a SAI route failure (SONiC). Each
size logged 20 alerts for its 20 fault trials and no others, but there were **no
dedicated negative controls and no poller** at scale, and bgpd CPU was not
measured. At 2,000 the daemon uses over two cores while nothing changes, and the
slowest kernel evaluation took 1.4 s (longer than the 0.5 s debounce). Nothing is
claimed beyond 2,000 extra prefixes or 8 leaves.

## 9. What FRR 10.7.1 BMP delivered for EVPN (why BMP is only a trigger)

Raw: `results/bmp_reliability.json` (10 advertise/withdraw cycles; kernel installed
and removed the route in 10/10; capture alive, 0 parse errors).

| Monitors configured | EVPN NLRI in first 10 s | advertise: loc-rib / post-policy | withdraw: loc-rib / post-policy |
|---|---|---|---|
| loc-rib only | 28 | 2/10 / - | 1/10 / - |
| loc-rib + post-policy | 16 | 9/10 / 10/10 | 10/10 / 10/10 |

With loc-rib alone, most changes were not delivered. We did not diagnose the cause.

## What we could NOT show

* Any recall advantage over a periodic poller, or a false-positive advantage over a
  confirming poller on faults.
* A general benefit of H(k,t) or the liveness rule (only the 0.4 s flap cell, n=10).
  RevDep is not a separate mechanism here and was not ablated. Theorem 1 is not
  validated.
* Per-layer fault localisation (not implemented). eBPF, Merkle reconciliation,
  gNMI, ExaBGP: not used.
* Any comparison with GhostBuster or Batfish (not run).
* BMP RFC 9069 as the state source: expected state comes from `bgpd` over vty.
* Upstream bugs B1 (needs IPv6 updates via a route reflector), B2, B4, B5 (other
  images, or state the daemon does not read) were not run.
* Real ASIC behaviour, hardware forwarding, IPv6, EVPN multihoming, overlay ECMP,
  large fabrics, more than 2,000 extra prefixes, or detection of a wrong Loc-RIB.
* Tamper faults are artificial; stalls are SIGSTOP; SAI errors are injected by our
  wrapper. None is a field incident.
* **Blind spot:** on FRR leaves a rogue non-BGP route for a prefix BGP does not know
  is invisible to the daemon (`src/daemon/kernel.py`).

## Sample sizes and process notes

* Smaller samples than first planned: churn 900 events; convergence 10 blocks per
  condition with 30 s idle in 5 blocks each; flap 10 trials per cell; scale one run
  per size; BMP 10 cycles.
* After churn, leftover FDB entries (section 6) were removed before the later
  experiments, which require an alert-free baseline.
