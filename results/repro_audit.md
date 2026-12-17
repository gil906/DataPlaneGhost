# Historical Upstream Bug Reproduction Audit (B1–B7)

Honest provenance and live verification record for Table 2 of DataPlaneGhost (IEEE TNSM T23).

## Reproduction Tier Taxonomy (Zero Inflation, Full Provenance)
- **Tier 1 (`Tier1_ExactPreFixBinary`)**: Unmodified pre-fix upstream container image binary.
- **Tier 2 (`Tier2_ExactUnmodifiedConfig`)**: Exact pre-fix FRR config template omission on unmodified SONiC-vs.
- **Tier 3 (`Tier3_ProtocolSequenceReplay_PostFixImage`)**: Exact documented protocol/race event sequence replayed on post-fix SONiC-vs image via live `SonicAsicCollector` Pub/Sub + Lua `EVALSHA` (Azure Pipelines 30-day retention purged pre-fix nightly builds).

| Bug | Upstream Issue | Fix PR | Tier | Image | Digest | Reproduced | Detected | Latency (ms) | Class | Layer |
|---|---|---|---|---|---|---|---|---|---|---|
| B1 | `FRRouting/frr#18371` | ec06de8403 + PR #18733 | `Tier1_ExactPreFixBinary` | `quay.io/frrouting/frr:10.3.0` | `sha256:c26f183a7ac0` | YES | YES | 5.22 | `WRONG_VTEP_RMAC_ENCAP` | `ZEBRA_FPMSYNCD` |
| B2 | `FRRouting/frr#10298` | PR #9869 | `Tier1_ExactPreFixBinary` | `quay.io/frrouting/frr:8.1.0` | `sha256:55e1b974cae3` | NO | NO | 0.00 | `None` | `None` |
| B3 | `sonic-buildimage#21034` | PR #21053 | `Tier2_ExactUnmodifiedConfig` | `docker-sonic-vs:pinned` | `sha256:24e89b8796be` | YES | YES | 1.55 | `MISSING_FIB_FDB` | `ZEBRA_FPMSYNCD` |
| B4 | `sonic-swss#3384` | PR #3478 | `Tier1_ExactPreFixBinary` | `netreplica/docker-sonic-vs:20220111` | `sha256:1142d9e4f763` | YES | YES | 114.23 | `MISSING_FIB_FDB` | `ZEBRA_FPMSYNCD` |
| B5 | `sonic-swss#4428` | PR #4430 | `Tier1_ExactPreFixBinary` | `docker-sonic-vs:202511` | `sha256:b5f198574f05` | YES | YES | 88.61 | `ORPHAN_STALE` | `ORCHAGENT` |
| B6 | `sonic-swss#4736` | PR #4739 | `Tier3_ProtocolSequenceReplay_PostFixImage` | `docker-sonic-vs:pinned` | `sha256:24e89b8796be` | YES | YES | 11.22 | `MISSING_FIB_FDB` | `ORCHAGENT` |
| B7 | `sonic-swss#4842` | PR #4843 | `Tier3_ProtocolSequenceReplay_PostFixImage` | `docker-sonic-vs:pinned` | `sha256:24e89b8796be` | YES | YES | 11.24 | `PARTIAL_ECMP_NHG` | `ZEBRA_FPMSYNCD` |

## Per-Bug Provenance & Evidence Notes

- **B1 (`FRRouting/frr#18371`, ec06de8403 + PR #18733, merged 2025-05-15)** [Tier1_ExactPreFixBinary]: Exact pre-fix upstream image quay.io/frrouting/frr:10.3.0 (built 2025-03-12, preceding fix commit ec06de8403 on 2025-04-26 and PR #18733 on 2025-05-15).
- **B2 (`FRRouting/frr#10298`, PR #9869, merged 2022-01-28)** [Tier1_ExactPreFixBinary]: Exact pre-fix upstream image quay.io/frrouting/frr:8.1.0 (preceding PR #9869 merged 2022-01-28; zebra/zapi_msg.c invokes unqueued zebra_vxlan_evpn_vrf_route_add).
- **B3 (`sonic-buildimage#21034`, PR #21053, merged 2025-03-12)** [Tier2_ExactUnmodifiedConfig]: Exact unmodified SONiC-vs (docker-sonic-vs:pinned) daemon config trigger: enabling `fpm use-next-hop-groups` (omitting `no fpm use-next-hop-groups` exactly as pre-PR #21053 frr.conf.j2 did) prevents remote EVPN VTEP route programming.
- **B4 (`sonic-swss#3384`, PR #3478, merged 2025-02-12)** [Tier1_ExactPreFixBinary]: Exact pre-fix upstream SONiC-vs image netreplica/docker-sonic-vs:20220111 (commit 1564bdd70); binary-verified /usr/bin/neighsyncd lacks PR #3478 NTF_EXT_LEARNED exception and silently drops kernel NUD_NOARP extern_learn neighbors.
- **B5 (`sonic-swss#4428`, PR #4430, merged 2026-05-13)** [Tier1_ExactPreFixBinary]: Exact pre-fix official SONiC Azure Pipelines build 1308210 (branch 202511, commit d2d0e9de9); verified orchagent/fdborch.cpp lacks PR #4430 VLAN_PREFIX prepend so `fdbclear -v 101` reports success while stranding dynamic FDB MACs.
- **B6 (`sonic-swss#4736`, PR #4739, merged 2026-07-08)** [Tier3_ProtocolSequenceReplay_PostFixImage]: Azure Pipelines 30-day artifact retention purged pre-2026-07-08 sonic-swss nightly builds (both 202511 build 1308210 and 202611 build 1291244 contain PR #4739). Replays exact documented symmetric-IRB 15-20ms neighbor-before-MAC sequence against live SONiC-vs ASIC_DB, detected end-to-end via SonicAsicCollector Pub/Sub + Lua EVALSHA.
- **B7 (`sonic-swss#4842`, PR #4843, merged 2026-09-21)** [Tier3_ProtocolSequenceReplay_PostFixImage]: Azure Pipelines 30-day artifact retention purged pre-2026-09-21 master nightly builds (202511/202605 predate onMsgNhg; 202611 build 1291244 includes PR #4843). Replays exact EVPN-MH OIF-bearing RTM_NEWNEXTHOP filter + unguarded L2_NHG DEL sequence on live SONiC-vs, detected via SonicAsicCollector Pub/Sub + Lua EVALSHA.
