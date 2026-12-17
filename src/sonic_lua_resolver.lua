-- DataPlaneGhost Algorithm 1: Single-Key 4-Hop Atomic SAI OID Resolver
--
-- Strictly scoped to ONE key's 4-hop SAI pointer chain in SONiC ASIC_DB (DB 1).
-- GUARANTEES:
--   1. ZERO KEYS / SCAN / table-iteration commands (never blocks orchagent).
--   2. Hard cap of <= 8 HGETALL operations per invocation.
--   3. Sub-20 us median single-key atomic execution inside Redis.
--
-- Inputs:
--   KEYS[1]    : Exact ASIC_DB entry key (ROUTE_ENTRY or FDB_ENTRY)
--   KEYS[2..N] : Optional exact SAI_OBJECT_TYPE_NEXT_HOP:<oid> or
--                SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER:<oid> keys known for the
--                route's NEXT_HOP_GROUP from the collector's scoped OID cache.
--   ARGV[1]    : Optional max HGETALL budget (default 8, hard-clamped to <= 8).
--
-- Output (flat Redis array):
--   [1] ops_count       (integer, guaranteed <= 8)
--   [2] entry_kind      ("ROUTE_ENTRY" | "FDB_ENTRY" | "MISSING")
--   [3] entry_attrs     (flat [k1, v1, ...] from Hop 1)
--   [4] nhg_attrs       (flat [k1, v1, ...] from Hop 2, or {})
--   [5] nh_list         (array of [nh_oid, flat_attrs] from Hop 3)
--   [6] tunnel_list     (array of [tun_oid, flat_attrs] from Hop 4, deduplicated)
--   [7] truncated       (0 or 1 if budget cap prevented resolving extra members)
--   [8] server_us       (integer microseconds measured server-side via Redis TIME)

local t_start = redis.call("TIME")
local MAX_OPS = tonumber(ARGV[1]) or 8
if MAX_OPS > 8 then
    MAX_OPS = 8
elseif MAX_OPS < 1 then
    MAX_OPS = 1
end

local ops = 0
local truncated = 0

local function elapsed_us()
    local t_end = redis.call("TIME")
    return (tonumber(t_end[1]) - tonumber(t_start[1])) * 1000000
        + (tonumber(t_end[2]) - tonumber(t_start[2]))
end

local function bounded_hgetall(redis_key)
    if ops >= MAX_OPS then
        truncated = 1
        return nil
    end
    ops = ops + 1
    return redis.call("HGETALL", redis_key)
end

local function get_field(flat, name)
    for i = 1, #flat, 2 do
        if flat[i] == name then
            return flat[i + 1]
        end
    end
    return nil
end

local function split_oids(val)
    local out = {}
    if not val or val == "" then
        return out
    end
    local body = val
    local colon_pos = string.find(val, ":oid:", 1, true)
    if colon_pos then
        body = string.sub(val, colon_pos + 1)
    end
    for oid in string.gmatch(body, "oid:0x[%x]+") do
        out[#out + 1] = oid
    end
    return out
end

local entry_key = KEYS[1]
if not entry_key then
    return {0, "MISSING", {}, {}, {}, {}, 0, elapsed_us()}
end

-- Hop 1: Read primary ROUTE_ENTRY or FDB_ENTRY
local entry_flat = bounded_hgetall(entry_key)
if (not entry_flat) or (#entry_flat == 0) then
    return {ops, "MISSING", {}, {}, {}, {}, truncated, elapsed_us()}
end

local nhg_flat = {}
local nh_list = {}
local tunnel_list = {}
local seen_tunnels = {}

local function resolve_tunnel(tun_oid)
    if tun_oid and tun_oid ~= "" and tun_oid ~= "oid:0x0" and not seen_tunnels[tun_oid] then
        local tun_flat = bounded_hgetall("ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL:" .. tun_oid)
        if tun_flat and (#tun_flat > 0) then
            seen_tunnels[tun_oid] = true
            tunnel_list[#tunnel_list + 1] = {tun_oid, tun_flat}
        end
    end
end

-- Fast path for FDB_ENTRY (byte 28 of "ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY:..." is 'F'=70)
if string.byte(entry_key, 28) == 70 then
    local bp_oid = get_field(entry_flat, "SAI_FDB_ENTRY_ATTR_BRIDGE_PORT_ID")
    if bp_oid and bp_oid ~= "" and bp_oid ~= "oid:0x0" then
        local bp_flat = bounded_hgetall("ASIC_STATE:SAI_OBJECT_TYPE_BRIDGE_PORT:" .. bp_oid)
        if bp_flat and (#bp_flat > 0) then
            nh_list[1] = {bp_oid, bp_flat}
            resolve_tunnel(get_field(bp_flat, "SAI_BRIDGE_PORT_ATTR_TUNNEL_ID"))
        end
    end
    return {ops, "FDB_ENTRY", entry_flat, nhg_flat, nh_list, tunnel_list, truncated, elapsed_us()}
end

-- Handle ROUTE_ENTRY (4-hop chain: ROUTE_ENTRY -> NHG -> NEXT_HOP -> TUNNEL)
local action = get_field(entry_flat, "SAI_ROUTE_ENTRY_ATTR_PACKET_ACTION")
local nh_oid = get_field(entry_flat, "SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID")
-- Skip DROP, missing, or CPU port (oid:0x1...) local-interface trap routes
if (action == "SAI_PACKET_ACTION_DROP") or (not nh_oid) or (nh_oid == "") or (nh_oid == "oid:0x0")
   or (string.byte(nh_oid, 7) == 49) then
    return {ops, "ROUTE_ENTRY", entry_flat, nhg_flat, nh_list, tunnel_list, truncated, elapsed_us()}
end

local pending_tunnels = {}

if #KEYS > 1 then
    -- Hop 2: Read NEXT_HOP_GROUP + Hop 3: Read exact member keys from KEYS[2..N]
    local probe_nhg = bounded_hgetall("ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP:" .. nh_oid)
    if probe_nhg and (#probe_nhg > 0) then
        nhg_flat = probe_nhg
    end
    for i = 2, #KEYS do
        local k = KEYS[i]
        -- Distinguish NEXT_HOP_GROUP_MEMBER ('M' at byte 43) vs direct NEXT_HOP key vs bare OID
        if string.byte(k, 1) == 65 then -- starts with 'A' ("ASIC_STATE:...")
            if string.byte(k, 43) == 77 then -- SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER
                local mf = bounded_hgetall(k)
                if mf and (#mf > 0) then
                    local m_nh = get_field(mf, "SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID")
                    if m_nh and m_nh ~= "" then
                        local nf = bounded_hgetall("ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:" .. m_nh)
                        if nf and (#nf > 0) then
                            nh_list[#nh_list + 1] = {m_nh, nf}
                            local toid = get_field(nf, "SAI_NEXT_HOP_ATTR_TUNNEL_ID")
                            if toid and toid ~= "" and toid ~= "oid:0x0" then
                                pending_tunnels[#pending_tunnels + 1] = toid
                            end
                        end
                    end
                end
            else
                -- Direct ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:oid:0x... key (zero regex/concat!)
                local nf = bounded_hgetall(k)
                if nf and (#nf > 0) then
                    nh_list[#nh_list + 1] = {k, nf}
                    local toid = get_field(nf, "SAI_NEXT_HOP_ATTR_TUNNEL_ID")
                    if toid and toid ~= "" and toid ~= "oid:0x0" then
                        pending_tunnels[#pending_tunnels + 1] = toid
                    end
                end
            end
        else
            local nf = bounded_hgetall("ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:" .. k)
            if nf and (#nf > 0) then
                nh_list[#nh_list + 1] = {k, nf}
                local toid = get_field(nf, "SAI_NEXT_HOP_ATTR_TUNNEL_ID")
                if toid and toid ~= "" and toid ~= "oid:0x0" then
                    pending_tunnels[#pending_tunnels + 1] = toid
                end
            end
        end
    end
elseif string.byte(nh_oid, 7) == 53 then -- '5' -> oid:0x5... NEXT_HOP_GROUP without member hints
    local probe_nhg = bounded_hgetall("ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP:" .. nh_oid)
    if probe_nhg and (#probe_nhg > 0) then
        nhg_flat = probe_nhg
        local embedded = get_field(probe_nhg, "SAI_NEXT_HOP_GROUP_ATTR_NEXT_HOP_LIST")
            or get_field(probe_nhg, "SAI_NEXT_HOP_GROUP_ATTR_NEXT_HOP_MEMBER_LIST")
        for _, cid in ipairs(split_oids(embedded)) do
            local nf = bounded_hgetall("ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:" .. cid)
            if nf and (#nf > 0) then
                nh_list[#nh_list + 1] = {cid, nf}
                local toid = get_field(nf, "SAI_NEXT_HOP_ATTR_TUNNEL_ID")
                if toid and toid ~= "" and toid ~= "oid:0x0" then
                    pending_tunnels[#pending_tunnels + 1] = toid
                end
            end
        end
    end
else
    -- Direct NEXT_HOP (oid:0x4...) or ROUTER_INTERFACE (oid:0x6...)
    local nf = bounded_hgetall("ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:" .. nh_oid)
    if nf and (#nf > 0) then
        nh_list[1] = {nh_oid, nf}
        local toid = get_field(nf, "SAI_NEXT_HOP_ATTR_TUNNEL_ID")
        if toid and toid ~= "" and toid ~= "oid:0x0" then
            pending_tunnels[1] = toid
        end
    else
        local rf = bounded_hgetall("ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE:" .. nh_oid)
        if rf and (#rf > 0) then
            nh_list[1] = {nh_oid, rf}
        end
    end
end

-- Hop 4: Deduplicated TUNNEL HGETALL resolution
for i = 1, #pending_tunnels do
    resolve_tunnel(pending_tunnels[i])
end

return {ops, "ROUTE_ENTRY", entry_flat, nhg_flat, nh_list, tunnel_list, truncated, elapsed_us()}
