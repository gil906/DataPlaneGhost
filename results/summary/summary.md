# Generated summary (scripts/analyze.py)

## Faults: totals
| detector | detected | recall_wilson95 | pooled_from_command_median_s | pooled_p95_s | pooled_max_s | event_neg_with_alert | event_neg_wilson95 | noop_neg_with_alert | noop_neg_wilson95 | all_neg_with_alert | all_neg_wilson95 | other_key_alerts_in_pos_windows |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| full | 280/280 | [0.986, 1.000] | 2.011 | 3.286 | 3.356 | 0/160 | [0.000, 0.023] | 0/140 | [0.000, 0.027] | 0/300 | [0.000, 0.013] | 0 |
| no_history | 280/280 | [0.986, 1.000] | 0.962 | 3.202 | 3.356 | 0/160 | [0.000, 0.023] | 0/140 | [0.000, 0.027] | 0/300 | [0.000, 0.013] | 0 |
| no_liveness | 280/280 | [0.986, 1.000] | 2.011 | 3.286 | 3.356 | 0/160 | [0.000, 0.023] | 0/140 | [0.000, 0.027] | 0/300 | [0.000, 0.013] | 0 |
| poller | 280/280 | [0.986, 1.000] | 4.948 | 9.665 | 11.207 | 5/160 | [0.013, 0.071] | 0/140 | [0.000, 0.027] | 5/300 | [0.007, 0.038] | 1 |

counts: `{"trials": 580, "positive_scored": 280, "negative_scored": 300, "excluded": 0, "unconfirmed": 0, "exclusion_reasons": {}, "heal_errors": 0}`

## Faults: per class
| class | category | trials | excluded | unconfirmed_pos | unconfirmed_neg | negative_kind | full_detected | no_history_detected | no_liveness_detected | poller_detected | full_neg_with_alert | no_history_neg_with_alert | no_liveness_neg_with_alert | poller_neg_with_alert |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| frr_blackhole | tamper | 40 | 0 | 0 | 0 | no-op | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| frr_fdb_rewrite | tamper | 40 | 0 | 0 | 0 | no-op | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| frr_nexthop_rewrite | tamper | 40 | 0 | 0 | 0 | no-op | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| frr_partial_ecmp | tamper | 40 | 0 | 0 | 0 | no-op | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| frr_rmac_rewrite | tamper | 40 | 0 | 0 | 0 | no-op | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| frr_selfheal_delete | transient | 20 | 0 | 0 | 0 | no-op | - | - | - | - | 0/20 | 0/20 | 0/20 | 0/20 |
| frr_stall_advertise | fib_stall | 40 | 0 | 0 | 0 | event-driven | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| frr_stall_move | fib_stall | 40 | 0 | 0 | 0 | event-driven | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| frr_stall_withdraw | fib_stall | 40 | 0 | 0 | 0 | event-driven | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 1/20 |
| frr_vrf_leak | tamper | 40 | 0 | 0 | 0 | no-op | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| sonic_sai_fdb | sai_failure | 40 | 0 | 0 | 0 | event-driven | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| sonic_sai_nhg | sai_failure | 40 | 0 | 0 | 0 | event-driven | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| sonic_sai_route | sai_failure | 40 | 0 | 0 | 0 | event-driven | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |
| sonic_stall_advertise | pipeline_stall | 40 | 0 | 0 | 0 | event-driven | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 2/20 |
| sonic_stall_withdraw | pipeline_stall | 40 | 0 | 0 | 0 | event-driven | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 2/20 |

## Faults: latency from injection command, per class
| class | detector | n | min_s | median_s | p95_s | max_s | inject_cmd_median_s |
|---|---|---|---|---|---|---|---|
| frr_blackhole | full | 20 | 0.651 | 0.748 | 0.777 | 0.780 | 0.003 |
| frr_blackhole | no_history | 20 | 0.651 | 0.748 | 0.777 | 0.780 | 0.003 |
| frr_blackhole | no_liveness | 20 | 0.651 | 0.748 | 0.777 | 0.780 | 0.003 |
| frr_blackhole | poller | 20 | 0.385 | 4.390 | 9.576 | 10.060 | 0.003 |
| frr_fdb_rewrite | full | 20 | 0.599 | 0.743 | 0.776 | 0.777 | 0.003 |
| frr_fdb_rewrite | no_history | 20 | 0.599 | 0.743 | 0.776 | 0.777 | 0.003 |
| frr_fdb_rewrite | no_liveness | 20 | 0.599 | 0.743 | 0.776 | 0.777 | 0.003 |
| frr_fdb_rewrite | poller | 20 | 0.888 | 4.244 | 8.031 | 9.745 | 0.003 |
| frr_nexthop_rewrite | full | 20 | 0.659 | 0.731 | 0.766 | 0.767 | 0.004 |
| frr_nexthop_rewrite | no_history | 20 | 0.659 | 0.731 | 0.766 | 0.767 | 0.004 |
| frr_nexthop_rewrite | no_liveness | 20 | 0.659 | 0.731 | 0.766 | 0.767 | 0.004 |
| frr_nexthop_rewrite | poller | 20 | 0.411 | 6.821 | 9.729 | 9.819 | 0.004 |
| frr_partial_ecmp | full | 20 | 0.652 | 0.733 | 0.764 | 0.766 | 0.007 |
| frr_partial_ecmp | no_history | 20 | 0.652 | 0.733 | 0.764 | 0.766 | 0.007 |
| frr_partial_ecmp | no_liveness | 20 | 0.652 | 0.733 | 0.764 | 0.766 | 0.007 |
| frr_partial_ecmp | poller | 20 | 0.544 | 4.210 | 8.777 | 9.010 | 0.007 |
| frr_rmac_rewrite | full | 20 | 0.671 | 0.731 | 0.786 | 0.816 | 0.003 |
| frr_rmac_rewrite | no_history | 20 | 0.671 | 0.731 | 0.786 | 0.816 | 0.003 |
| frr_rmac_rewrite | no_liveness | 20 | 0.671 | 0.731 | 0.786 | 0.816 | 0.003 |
| frr_rmac_rewrite | poller | 20 | 0.196 | 4.149 | 9.540 | 9.897 | 0.003 |
| frr_stall_advertise | full | 20 | 2.178 | 2.302 | 2.448 | 2.450 | 0.101 |
| frr_stall_advertise | no_history | 20 | 1.061 | 1.222 | 1.304 | 1.320 | 0.101 |
| frr_stall_advertise | no_liveness | 20 | 2.178 | 2.302 | 2.448 | 2.450 | 0.101 |
| frr_stall_advertise | poller | 20 | 0.456 | 5.002 | 9.230 | 10.031 | 0.101 |
| frr_stall_move | full | 20 | 2.225 | 2.325 | 2.416 | 2.432 | 0.170 |
| frr_stall_move | no_history | 20 | 1.131 | 1.202 | 1.266 | 1.276 | 0.170 |
| frr_stall_move | no_liveness | 20 | 2.225 | 2.325 | 2.416 | 2.432 | 0.170 |
| frr_stall_move | poller | 20 | 0.655 | 4.642 | 8.598 | 9.721 | 0.170 |
| frr_stall_withdraw | full | 20 | 2.122 | 2.291 | 2.331 | 2.402 | 0.126 |
| frr_stall_withdraw | no_history | 20 | 1.095 | 1.192 | 1.270 | 1.310 | 0.126 |
| frr_stall_withdraw | no_liveness | 20 | 2.122 | 2.291 | 2.331 | 2.402 | 0.126 |
| frr_stall_withdraw | poller | 20 | 0.830 | 5.631 | 9.670 | 9.811 | 0.126 |
| frr_vrf_leak | full | 20 | 0.619 | 0.738 | 0.763 | 0.772 | 0.007 |
| frr_vrf_leak | no_history | 20 | 0.619 | 0.738 | 0.763 | 0.772 | 0.007 |
| frr_vrf_leak | no_liveness | 20 | 0.619 | 0.738 | 0.763 | 0.772 | 0.007 |
| frr_vrf_leak | poller | 20 | 0.655 | 5.746 | 8.982 | 9.342 | 0.007 |
| sonic_sai_fdb | full | 20 | 1.935 | 2.007 | 2.061 | 2.061 | 2.152 |
| sonic_sai_fdb | no_history | 20 | 0.906 | 0.949 | 1.009 | 1.020 | 2.152 |
| sonic_sai_fdb | no_liveness | 20 | 1.935 | 2.007 | 2.061 | 2.061 | 2.152 |
| sonic_sai_fdb | poller | 20 | 0.828 | 4.605 | 9.500 | 10.057 | 2.152 |
| sonic_sai_nhg | full | 20 | 2.409 | 3.311 | 3.350 | 3.356 | 0.153 |
| sonic_sai_nhg | no_history | 20 | 2.281 | 3.237 | 3.338 | 3.356 | 0.153 |
| sonic_sai_nhg | no_liveness | 20 | 2.409 | 3.311 | 3.350 | 3.356 | 0.153 |
| sonic_sai_nhg | poller | 20 | 2.742 | 6.585 | 10.209 | 11.207 | 0.153 |
| sonic_sai_route | full | 20 | 2.011 | 2.083 | 2.125 | 2.126 | 0.154 |
| sonic_sai_route | no_history | 20 | 0.972 | 1.018 | 1.081 | 1.082 | 0.154 |
| sonic_sai_route | no_liveness | 20 | 2.011 | 2.083 | 2.125 | 2.126 | 0.154 |
| sonic_sai_route | poller | 20 | 0.622 | 3.902 | 9.797 | 10.110 | 0.154 |
| sonic_stall_advertise | full | 20 | 1.943 | 2.036 | 2.099 | 2.137 | 0.124 |
| sonic_stall_advertise | no_history | 20 | 0.949 | 0.996 | 1.037 | 1.045 | 0.124 |
| sonic_stall_advertise | no_liveness | 20 | 1.943 | 2.036 | 2.099 | 2.137 | 0.124 |
| sonic_stall_advertise | poller | 20 | 0.769 | 5.252 | 7.708 | 8.909 | 0.124 |
| sonic_stall_withdraw | full | 20 | 1.967 | 2.044 | 2.091 | 2.119 | 0.118 |
| sonic_stall_withdraw | no_history | 20 | 0.940 | 0.999 | 1.059 | 1.078 | 0.118 |
| sonic_stall_withdraw | no_liveness | 20 | 1.967 | 2.044 | 2.091 | 2.119 | 0.118 |
| sonic_stall_withdraw | poller | 20 | 0.588 | 2.827 | 8.221 | 9.351 | 0.118 |

## Faults: poller requiring 2 consecutive polls, false alerts only
| run | negatives | trials_with_alert | wilson95 |
|---|---|---|---|
| faults | event-driven | 0/160 | [0.000, 0.023] |
| faults | no-op | 0/140 | [0.000, 0.027] |

Detection by this rule is not measurable: windows are shorter than two poll periods.

## Faults: did the trial window contain any traced state change?
| trial_kind | trials_with_traces | with_any_expected_or_observed_change |
|---|---|---|
| positive | 280 | 280 |
| event-driven negative | 160 | 160 |
| no-op negative | 140 | 0 |

## Faults: every alert in the logs, by where it occurred
| run | detector | where | alert_onsets |
|---|---|---|---|
| faults | full | positive window, injected key (detection) | 322 |
| faults | no_history | positive window, injected key (detection) | 322 |
| faults | no_liveness | positive window, injected key (detection) | 322 |
| faults | poller | negative-trial window (false alert) | 5 |
| faults | poller | outside trial windows (prepare, jitter, heal) | 12 |
| faults | poller | positive window, injected key (detection) | 321 |
| faults | poller | positive window, other key | 1 |

## SAI next-hop-group member failure: shape of the resulting divergence
| next_hop_counts_of_non_full_vtep_routes | trials | of |
|---|---|---|
| [1] | 20 | 20 |

## B3 runtime replay: totals
| detector | detected | recall_wilson95 | pooled_from_command_median_s | pooled_p95_s | pooled_max_s | event_neg_with_alert | event_neg_wilson95 | noop_neg_with_alert | noop_neg_wilson95 | all_neg_with_alert | all_neg_wilson95 | other_key_alerts_in_pos_windows |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| full | 20/20 | [0.839, 1.000] | 2.036 | 2.154 | 2.216 | 0/20 | [0.000, 0.161] | 0/0 | - | 0/20 | [0.000, 0.161] | 1040 |
| no_history | 20/20 | [0.839, 1.000] | 1.002 | 1.079 | 1.092 | 0/20 | [0.000, 0.161] | 0/0 | - | 0/20 | [0.000, 0.161] | 1040 |
| no_liveness | 20/20 | [0.839, 1.000] | 2.036 | 2.154 | 2.216 | 0/20 | [0.000, 0.161] | 0/0 | - | 0/20 | [0.000, 0.161] | 1040 |
| poller | 20/20 | [0.839, 1.000] | 5.571 | 8.547 | 9.063 | 0/20 | [0.000, 0.161] | 0/0 | - | 0/20 | [0.000, 0.161] | 832 |

counts: `{"trials": 40, "positive_scored": 20, "negative_scored": 20, "excluded": 0, "unconfirmed": 0, "exclusion_reasons": {}, "heal_errors": 0}`

## B3 runtime replay: per class
| class | category | trials | excluded | unconfirmed_pos | unconfirmed_neg | negative_kind | full_detected | no_history_detected | no_liveness_detected | poller_detected | full_neg_with_alert | no_history_neg_with_alert | no_liveness_neg_with_alert | poller_neg_with_alert |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| b3_fpm_use_nhg | upstream_bug | 40 | 0 | 0 | 0 | event-driven | 20/20 | 20/20 | 20/20 | 20/20 | 0/20 | 0/20 | 0/20 | 0/20 |

## B3 runtime replay: latency from injection command, per class
| class | detector | n | min_s | median_s | p95_s | max_s | inject_cmd_median_s |
|---|---|---|---|---|---|---|---|
| b3_fpm_use_nhg | full | 20 | 1.986 | 2.036 | 2.154 | 2.216 | 0.128 |
| b3_fpm_use_nhg | no_history | 20 | 0.950 | 1.002 | 1.079 | 1.092 | 0.128 |
| b3_fpm_use_nhg | no_liveness | 20 | 1.986 | 2.036 | 2.154 | 2.216 | 0.128 |
| b3_fpm_use_nhg | poller | 20 | 0.897 | 5.571 | 8.547 | 9.063 | 0.128 |

## B3 runtime replay: poller requiring 2 consecutive polls, false alerts only
| run | negatives | trials_with_alert | wilson95 |
|---|---|---|---|
| b3 | event-driven | 0/20 | [0.000, 0.161] |

Detection by this rule is not measurable: windows are shorter than two poll periods.

## B3 runtime replay: did the trial window contain any traced state change?
(no rows)

## B3 runtime replay: every alert in the logs, by where it occurred
| run | detector | where | alert_onsets |
|---|---|---|---|
| b3 | full | positive window, injected key (detection) | 20 |
| b3 | full | positive window, other key | 1040 |
| b3 | no_history | positive window, injected key (detection) | 20 |
| b3 | no_history | positive window, other key | 1040 |
| b3 | no_liveness | positive window, injected key (detection) | 20 |
| b3 | no_liveness | positive window, other key | 1040 |
| b3 | poller | outside trial windows (prepare, jitter, heal) | 211 |
| b3 | poller | positive window, injected key (detection) | 20 |
| b3 | poller | positive window, other key | 832 |

## SONiC next-hop groups left behind (snapshot after the fault run)
| leaf | crm_nexthop_group_used | asic_next_hop_groups | groups_referenced_by_no_route | their_member_counts |
|---|---|---|---|---|
| leaf-sonic1 | 5 | 5 | 4 | {"3": 4} |
| leaf-sonic2 | 10 | 11 | 10 | {"0": 1, "3": 9} |
| leaf-sonic3 | 3 | 3 | 2 | {"3": 2} |
| leaf-sonic4 | 7 | 8 | 7 | {"3": 7} |

## Churn (no injected faults)
| detector | alert_episodes | distinct_leaf_keys | cleared_after_median_s | cleared_after_max_s | never_cleared | episodes_by_kind_reason | leaf_polls_with_alert |
|---|---|---|---|---|---|---|---|
| full | 71 | 65 | 39.04 | 211.70 | 43 | {"fdb:orphan": 71} |  |
| no_history | 71 | 65 | 40.37 | 212.90 | 43 | {"fdb:orphan": 71} |  |
| no_liveness | 71 | 65 | 39.04 | 211.70 | 43 | {"fdb:orphan": 71} |  |
| poller (10 s snapshot) | 132 | 124 |  |  |  | {"fdb": 91, "neigh": 2, "route": 25, "underlay": 14} | 458/960 |
| poller, 2 consecutive polls | 70 | 64 |  |  |  | {"fdb": 70} | 429/960 |

`{"actions_attempted": 897, "actions_failed": 0, "noop_draws": 3, "duration_s": 1170.3, "final_state_check": ["leaf-frr1/full: [[['fdb', 1002, '02:bb:00:00:0e:01'], 'orphan'], [['fdb', 1002, '02:bb:00:00:1a:01'], 'orphan'], [['fdb', 1004, '02:bb:00:00:25:01'], 'orphan']]", "leaf-frr1/no_history: [[['fdb', 1002, '02:bb:00:00:0e:01'], 'orphan'], [['fdb', 1002, '02:bb:00:00:1a:01'], 'orphan'], [['fdb', 1004, '02:bb:00:00:25:01'], 'orphan']]", "leaf-frr1/no_liveness: [[['fdb', 1002, '02:bb:00:00:0e:01'], 'orphan'], [['fdb', 1002, '02:bb:00:00:1a:01'], 'orphan'], [['fdb', 1004, '02:bb:00:00:25:01'], 'orphan']]", "leaf-frr2/full: [[['fdb', 1001, '02:bb:00:00:0c:01'], 'orphan'], [['fdb', 1002, '02:bb:00:00:0d:01'], 'orphan'], [['fdb', 1001, '02:bb:00:00:14:01'], 'orphan']]", "leaf-frr2/no_history: [[['fdb', 1001, '02:bb:00:00:0c:01'], 'orphan'], [['fdb', 1002, '02:bb:00:00:0d:01'], 'orphan'], [['fdb', 1001, '02:bb:00:00:14:01'], 'orphan']]", "leaf-frr2/no_liveness: [[['fdb', 1001, '02:bb:00:00:0c:01'], 'orphan'], [['fdb', 1002, '02:bb:00:00:0d:01'], 'orphan'], [['fdb', 1001, '02:bb:00:00:14:01'], 'orphan']]", "leaf-frr3/full: [[['fdb', 1003, '02:bb:00:00:05:01'], 'orphan'], [['fdb', 1004, '02:bb:00:00:08:01'], 'orphan'], [['fdb', 1001, '02:bb:00:00:10:01'], 'orphan']]", "leaf-frr3/no_history: [[['fdb', 1003, '02:bb:00:00:05:01'], 'orphan'], [['fdb', 1004, '02:bb:00:00:08:01'], 'orphan'], [['fdb', 1001, '02:bb:00:00:10:01'], 'orphan']]", "leaf-frr3/no_liveness: [[['fdb', 1003, '02:bb:00:00:05:01'], 'orphan'], [['fdb', 1004, '02:bb:00:00:08:01'], 'orphan'], [['fdb', 1001, '02:bb:00:00:10:01'], 'orphan']]", "leaf-frr4/full: [[['fdb', 1002, '02:bb:00:00:01:01'], 'orphan'], [['fdb', 1003, '02:bb:00:00:07:01'], 'orphan'], [['fdb', 1003, '02:bb:00:00:0f:01'], 'orphan']]", "leaf-frr4/no_history: [[['fdb', 1002, '02:bb:00:00:01:01'], 'orphan'], [['fdb', 1003, '02:bb:00:00:07:01'], 'orphan'], [['fdb', 1003, '02:bb:00:00:0f:01'], 'orphan']]", "leaf-frr4/no_liveness: [[['fdb', 1002, '02:bb:00:00:01:01'], 'orphan'], [['fdb', 1003, '02:bb:00:00:07:01'], 'orphan'], [['fdb', 1003, '02:bb:00:00:0f:01'], 'orphan']]"], "initial_state_check": []}`

## Churn: attempted actions that visibly changed expected state
| event | attempted | with_expected_state_change |
|---|---|---|
| advertise | 232 | 232 |
| withdraw | 192 | 192 |
| move | 100 | 100 |
| mac_add | 109 | 109 |
| mac_del | 94 | 94 |
| mac_move | 74 | 74 |
| session_flap | 96 | 96 |
| session_restore | 96 | 96 |

## Churn: alerted FRR FDB keys, checked in the kernel
| bridge_lookup | bgp_still_advertises_mac | cleared_before_check | alerted_keys |
|---|---|---|---|
| not used (no untagged entry; frame is flooded) | False | False | 38 |
| not used (no untagged entry; frame is flooded) | False | True | 27 |

## Leftover VXLAN FDB entry: controlled reproduction (leaf-frr4)
| scenario | reps | leftover_vxlan_entry_after_removal | mac_learned_as_remote_first | vxlan_delete_event_seen | vxlan_self_entry_still_present_while_local |
|---|---|---|---|---|---|
| move_local | 5 | 5 | 5 | 0 | 5 |
| remote_only | 5 | 0 | 5 | 5 |  |

## Leftover VXLAN FDB entry: delivery of unicast frames to a silent host
| scenario | reps | reps_with_leftover_entry | reps_silent_to_bgp | as_left_delivered | as_left_outer_vteps | after_delete_delivered | after_delete_outer_vteps |
|---|---|---|---|---|---|---|---|
| move_local | 10 | 10 | 10 | 0/200 | 1 | 200/200 | 7 |
| move_local_aged | 10 | 10 | 10 | 0/200 | 1 | 200/200 | 7 |
| remote_only | 10 | 0 | 10 | 200/200 | 7 | 200/200 | 7 |

## Leftover VXLAN FDB entry: delivery before and after the silent host sends one ARP request
| reps | silent_delivered | after_speaking_delivered |
|---|---|---|
| 5 | 0/100 | 100/100 |

## Lab cleanups between experiments
| file | leftover_keys_deleted | clean_afterwards |
|---|---|---|
| b3/cleanup_after.json | 0 | True |
| churn/cleanup.json | 43 | True |
| convergence/cleanup_after.json | 0 | True |
| flap/cleanup_after.json | 0 | True |
| scale/cleanup_after.json | 0 | True |
| stale_fdb_cleanup_after_repro.json | 5 | True |

## Flap
| period_s | condition | n | excluded_or_unconfirmed | ref_installs_median | full | no_history | no_liveness | poller |
|---|---|---|---|---|---|---|---|---|
| 0.4 | healthy (trials with any alert) | 10 | 0 | 25.0 | 0/10 | 10/10 | 0/10 | 10/10 |
| 0.4 | SAI route failure (detections) | 10 | 0 | 25.0 | 10/10 | 10/10 | 0/10 | 8/10 |
| 1.0 | healthy (trials with any alert) | 10 | 0 | 10.0 | 0/10 | 0/10 | 0/10 | 4/10 |
| 1.0 | SAI route failure (detections) | 10 | 0 | 10.0 | 10/10 | 10/10 | 0/10 | 7/10 |
| 3.0 | healthy (trials with any alert) | 10 | 0 | 3.0 | 0/10 | 0/10 | 0/10 | 0/10 |
| 3.0 | SAI route failure (detections) | 10 | 0 | 3.0 | 8/10 | 10/10 | 0/10 | 4/10 |

## Convergence (per-event median over observer leaves)
| fib | op | daemon | blocks | events | median_ms | median_ci95_block_bootstrap | p95_ms | mean_ms |
|---|---|---|---|---|---|---|---|---|
| asic | advertise | off | 10 | 200 | 219.2 | [215.3, 220.1] | 221.2 | 218.0 |
| asic | advertise | on | 10 | 200 | 221.4 | [221.0, 221.9] | 237.9 | 224.2 |
| asic | withdraw | off | 10 | 200 | 218.1 | [214.5, 218.8] | 219.9 | 217.0 |
| asic | withdraw | on | 10 | 200 | 220.0 | [219.5, 220.6] | 242.7 | 223.3 |
| kernel | advertise | off | 10 | 200 | 214.6 | [213.6, 215.4] | 216.6 | 214.6 |
| kernel | advertise | on | 10 | 200 | 219.4 | [218.8, 220.7] | 242.8 | 223.3 |
| kernel | withdraw | off | 10 | 200 | 214.3 | [213.0, 214.8] | 216.1 | 214.1 |
| kernel | withdraw | on | 10 | 200 | 218.8 | [217.7, 220.4] | 244.8 | 222.9 |

## Convergence: daemon on minus off
| fib | op | median_on_minus_off_ms | ci95_ms_block_bootstrap | relative |
|---|---|---|---|---|
| kernel | advertise | 4.7 | [3.5, 6.5] | +2.2% |
| kernel | withdraw | 4.5 | [3.2, 6.9] | +2.1% |
| asic | advertise | 2.2 | [1.1, 6.3] | +1.0% |
| asic | withdraw | 2.0 | [1.0, 5.7] | +0.9% |

`{"events": 800, "observations": 5600, "negative_latencies": 0, "observations_missing": 0, "command_to_origin_median_ms": "81.1"}`

## Overhead
| phase | daemon | intervals | seconds | bgpd_cpu_pct_1core_8leaves | daemon_cpu_pct_1core_8sidecars | daemon_rss_mib_sum_mean | daemon_rss_mib_sum_max |
|---|---|---|---|---|---|---|---|
| churn | off | 10 | 462.6 | 1.7 |  |  |  |
| churn | on | 10 | 461.6 | 44.1 | 132.5 | 569.4 | 573.4 |
| idle | off | 5 | 150.0 | 0.5 |  |  |  |
| idle | on | 5 | 150.0 | 9.8 | 28.7 | 546.0 | 550.7 |

## Scale
| extra_prefixes | fib | all_observers_converged | clean_before_idle | keys_per_leaf | mean_eval_ms_idle | max_eval_ms | daemon_cpu_pct_all8_idle | daemon_rss_mib_all8 | faults_detected | faults_excluded_unclean_or_unconfirmed | latency_median_s | latency_max_s | converge_wait_s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | kernel | True | True | 191 | 124.2 | 186.9 | 33.8 | 545.8 | 10/10 | 0 | 0.77 | 0.914 | 0.1 |
| 0 | asic | True | True | 135 | 46.0 | 65.9 | 33.8 | 545.8 | 10/10 | 0 | 2.023 | 2.085 | 0.1 |
| 500 | kernel | True | True | 566 | 261.9 | 539.6 | 63.0 | 629.9 | 10/10 | 0 | 1.005 | 1.099 | 3.1 |
| 500 | asic | True | True | 635 | 133.1 | 200.7 | 63.0 | 629.9 | 10/10 | 0 | 2.34 | 2.418 | 3.1 |
| 2000 | kernel | True | True | 1691 | 815.5 | 1378.7 | 224.7 | 832.5 | 10/10 | 0 | 1.76 | 2.391 | 3.1 |
| 2000 | asic | True | True | 2135 | 449.3 | 961.4 | 224.7 | 832.5 | 10/10 | 0 | 3.774 | 4.173 | 3.1 |

## FRR 10.7.1 BMP EVPN delivery
| monitors | initial_dump_evpn_nlri | initial_dump_ipv4_nlri | cycles | capture_alive_at_end | parse_errors | advertise_kernel_ok | advertise_loc_rib | advertise_post_policy | withdraw_kernel_ok | withdraw_loc_rib | withdraw_post_policy |
|---|---|---|---|---|---|---|---|---|---|---|---|
| loc-rib | {"loc_rib": 28} | 69 | 10 | True | 0 | 10/10 | 2/10 | 0/10 | 10/10 | 1/10 | 0/10 |
| loc-rib+post-policy | {"loc_rib": 16} | 69 | 10 | True | 0 | 10/10 | 9/10 | 10/10 | 10/10 | 10/10 | 10/10 |

## Figures
- figures/detection_latency_cdf.png
- figures/convergence.png
