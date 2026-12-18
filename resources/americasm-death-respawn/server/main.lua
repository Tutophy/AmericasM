-- Server-authoritative death handling: hospital respawn, plus an optional downed state with a
-- respawn timer and EMS /revive. The downed state is on for every preset by default (shorter
-- timers outside rp-starter); see `rpDownedStateEnabled` in shared/config.lua.

do
    local mode = string.lower(tostring(GetConvar("amdeath_downed_state", tostring(DeathRespawnConfig.rpDownedStateEnabled))))
    if mode == "true" or mode == "on" or mode == "yes" then
        DeathRespawnConfig.rpDownedStateEnabled = true
    elseif mode == "false" or mode == "off" or mode == "no" then
        DeathRespawnConfig.rpDownedStateEnabled = false
    else
        DeathRespawnConfig.rpDownedStateEnabled = IsRoleplayPreset()
    end
    -- Roleplay waits for EMS; on the other presets the downed player is back in play quickly.
    if not IsRoleplayPreset() then
        DeathRespawnConfig.respawnTimerSecs =
            DeathRespawnConfig.freeroamRespawnTimerSecs or DeathRespawnConfig.respawnTimerSecs
        DeathRespawnConfig.bleedoutTimerSecs =
            DeathRespawnConfig.freeroamBleedoutTimerSecs or DeathRespawnConfig.bleedoutTimerSecs
    end
end

local downedPlayers = {} -- [playerId] = { downedAt, canRespawnAt, bleedoutAt, hospital, generation }
local recoveryGenerations = {} -- [playerId] = monotonic integer per death/recovery claim

local function nextRecoveryGeneration(pid)
    local gen = (recoveryGenerations[pid] or 0) + 1
    recoveryGenerations[pid] = gen
    return gen
end

local function isFiniteNumber(n)
    return type(n) == "number" and n == n and n ~= math.huge and n ~= -math.huge
end

local function parsePlayerId(raw)
    local n = tonumber(raw)
    if not isFiniteNumber(n) or math.floor(n) ~= n then
        return nil
    end
    local pid = math.floor(n)
    if pid < 1 or pid > 65535 then
        return nil
    end
    return pid
end

local CPR_MAX_DISTANCE = 8.0

local function isNearForCpr(medicPid, targetPid)
    if type(GetPlayerCoords) ~= "function" then
        return false
    end
    local mx, my, mz = GetPlayerCoords(medicPid)
    local tx, ty, tz = GetPlayerCoords(targetPid)
    if not (isFiniteNumber(mx) and isFiniteNumber(my) and isFiniteNumber(mz)
        and isFiniteNumber(tx) and isFiniteNumber(ty) and isFiniteNumber(tz)) then
        return false
    end
    local dx, dy, dz = mx - tx, my - ty, mz - tz
    local dist = math.sqrt(dx * dx + dy * dy + dz * dz)
    return isFiniteNumber(dist) and dist <= CPR_MAX_DISTANCE
end

local function hasAdminRevivePermission(src)
    if src == 0 then
        return true
    end
    local pid = parsePlayerId(src)
    if pid == nil then
        return false
    end
    return lib.isAllowed(pid, "admin.revive")
end

local function hasMedicalPermission(src)
    if src == 0 then
        return true
    end
    local pid = parsePlayerId(src)
    if pid == nil then
        return false
    end
    if lib.isAllowed(pid, "medical.revive") or lib.isAllowed(pid, "admin.revive") then
        return true
    end
    return false
end

-- A permission lookup crosses resource VMs and can query persistence on first use.
-- Share it across simultaneous patients, but never cache a grant across ticks.
local pendingDistress = {} -- [responderId][patientId] = alert
local activeDistress = {} -- [responderId][patientId] = true after delivery
local pendingClears = {} -- [responderId][patientId] = true until sent
local function trackDistress(responder, pid)
    local patients = activeDistress[responder] or {}
    patients[pid] = true
    activeDistress[responder] = patients
end

local function cancelDistress(pid)
    for responder, patients in pairs(activeDistress) do
        if patients[pid] then
            patients[pid] = nil
            if next(patients) == nil then
                activeDistress[responder] = nil
            end
            if responder == pid then
                TriggerClientEvent("cta:death:clearDistress", pid, pid)
            else
                local clears = pendingClears[responder] or {}
                clears[pid] = true
                pendingClears[responder] = clears
            end
        end
    end
    for responder, patients in pairs(pendingDistress) do
        patients[pid] = nil
        if next(patients) == nil then
            pendingDistress[responder] = nil
        end
    end
end

-- Sweep a bounded slice of delivered markers. Save the next pair before removal;
-- if a revive or drop erased it between ticks, restart from a live key.
local nextResponder, nextPatient
local function expireMovedMarkers(currentBucket, budget)
    local sent = 0
    for _ = 1, 16 do
        local patients = activeDistress[nextResponder]
        if not patients or not patients[nextPatient] then
            nextResponder, patients = next(activeDistress)
            if not patients then break end
            nextPatient = next(patients)
        end
        local responder, pid = nextResponder, nextPatient
        nextPatient = next(patients, pid)
        if not nextPatient then
            nextResponder = next(activeDistress, responder)
            if nextResponder then nextPatient = next(activeDistress[nextResponder]) end
        end

        local entry = downedPlayers[pid]
        if entry.distressBucket ~= currentBucket(pid) then
            entry.distressBucket = nil -- old coordinates stay invalid even after a return
        end
        if entry.distressBucket ~= currentBucket(responder) then
            patients[pid] = nil
            if next(patients) == nil then activeDistress[responder] = nil end
            TriggerClientEvent("cta:death:clearDistress", responder, pid)
            sent = sent + 1
        end
        if sent == budget or not nextResponder then break end
    end
    return sent
end

local function dispatchDistress()
    local checked, processed = 0, 0
    -- Clear old markers before any new alerts for a reused patient ID on the same ordered lane.
    for responder, patients in pairs(pendingClears) do
        for pid in pairs(patients) do
            if processed == 16 then
                return
            end
            TriggerClientEvent("cta:death:clearDistress", responder, pid)
            patients[pid] = nil
            processed = processed + 1
        end
        pendingClears[responder] = nil
    end
    if processed == 16 or (next(pendingDistress) == nil and next(activeDistress) == nil) then
        return
    end
    -- Read each player from the local routing snapshot at most once this tick.
    local buckets = {}
    local function currentBucket(pid)
        buckets[pid] = buckets[pid] or GetPlayerRoutingBucket(pid)
        return buckets[pid]
    end
    processed = processed + expireMovedMarkers(currentBucket, 16 - processed)
    for responder, patients in pairs(pendingDistress) do
        if checked == 8 or processed == 16 then
            break
        end
        checked = checked + 1
        if hasMedicalPermission(responder) then
            local bucket = currentBucket(responder)
            for pid, distress in pairs(patients) do
                if processed == 16 then
                    return -- leave the rest queued and recheck this responder next tick
                end
                -- Coordinates belong to the original world even if both players moved together.
                local entry = downedPlayers[pid]
                if entry and entry.distressBucket == bucket and currentBucket(pid) == bucket then
                    TriggerClientEvent("cta:death:emsDistress", responder, distress)
                    trackDistress(responder, pid)
                end
                patients[pid] = nil
                processed = processed + 1
            end
        end
        pendingDistress[responder] = nil
    end
end

local function clearDownedState(pid)
    cancelDistress(pid)
    downedPlayers[pid] = nil
    SetStateBag("player:" .. tostring(pid), "death:respawnPending", false, false)
    SetStateBag("player:" .. tostring(pid), "player:recoveryPending", false, true)
    SetStateBag("player:" .. tostring(pid), "player:downed", false, true)
    -- Revived/respawned players are alive again; americasm-spawnmanager gates client respawn
    -- requests on this flag (it is only set to false by playerDied).
    SetStateBag("player:" .. tostring(pid), "spawn:alive", true, true)
end

-- The global RevivePlayer (an admin, the console or another resource) clears player:downed
-- without telling this resource. Such a downed entry is stale: the player is alive again.
local function revivedElsewhere(pid, entry)
    if entry == nil or entry.downedAt == nil or type(GetStateBag) ~= "function" then
        return false
    end
    return GetStateBag("player:" .. tostring(pid), "player:downed") ~= true
end

local function respawnPlayerAtHospital(playerId, forceInstant)
    local pid = parsePlayerId(playerId)
    if pid == nil then
        return false, "invalid player id"
    end
    local entry = downedPlayers[pid]
    if revivedElsewhere(pid, entry) then
        -- Never pull a living player to the hospital on an old timer or /respawn.
        clearDownedState(pid)
        return false, "you are not incapacitated"
    end
    local now = os.time()
    if not forceInstant then
        if entry == nil then
            return false, "you are not incapacitated"
        end
        if entry.canRespawnAt == nil then
            return false, "hospital respawn pending"
        end
        if now < entry.canRespawnAt then
            local waitSecs = entry.canRespawnAt - now
            TriggerClientEvent("cta:death:timerSync", pid, {
                respawnSecsLeft = waitSecs,
                bleedoutSecsLeft = math.max(0, (entry.bleedoutAt or now) - now),
                generation = entry.generation,
            })
            return false, "respawn available in " .. tostring(waitSecs) .. "s"
        end
    end
    local hospital = (entry and entry.hospital) or DeathRespawnConfig.hospitals[1]
    local gen = (entry and entry.generation) or (recoveryGenerations[pid] or 0)
    clearDownedState(pid)
    -- Move first: the revive that follows respawns the player where the server last placed them.
    if type(SetPlayerCoords) == "function" then
        SetPlayerCoords(pid, hospital.x, hospital.y, hospital.z, hospital.heading)
    end
    if type(RevivePlayer) == "function" then
        RevivePlayer(pid, 100.0)
    end
    TriggerClientEvent("cta:death:respawnAt", pid, {
        hospitalId = hospital.id,
        label = hospital.label,
        x = hospital.x,
        y = hospital.y,
        z = hospital.z,
        heading = hospital.heading,
        generation = gen,
    })
    TriggerClientEvent(
        "cta:ui:chatMessage",
        pid,
        "Medical",
        "Respawned at " .. hospital.label .. "."
    )
    return true, hospital
end

local function markPlayerDowned(playerId, x, y, z)
    local pid = parsePlayerId(playerId)
    if pid == nil then
        return false, "invalid player id"
    end
    if downedPlayers[pid] then
        cancelDistress(pid)
    end
    local hospital = PickNearestHospital(x, y, z)
    local gen = nextRecoveryGeneration(pid)
    if not DeathRespawnConfig.enabled or not DeathRespawnConfig.rpDownedStateEnabled then
        -- Respawn after the game has finished the death (a ped revived mid-fall dies again on
        -- landing), at the hospital nearest to where the player died.
        local delayMs = DeathRespawnConfig.freeroamRespawnDelayMs or 3000
        local pending = { hospital = hospital, generation = gen }
        downedPlayers[pid] = pending
        -- Keep the server-only claim for Rust fallback suppression, and replicate the
        -- authoritative pending-recovery signal so clients do not locally release early (B10).
        SetStateBag("player:" .. tostring(pid), "death:respawnPending", true, false)
        SetStateBag("player:" .. tostring(pid), "player:recoveryPending", true, true)
        SetStateBag("player:" .. tostring(pid), "player:recoveryGen", gen, true)
        TriggerClientEvent("cta:death:respawnPending", pid, {
            generation = gen,
            delayMs = delayMs,
            hospitalLabel = hospital.label,
        })
        SetTimeout(delayMs, function()
            if downedPlayers[pid] == pending then
                respawnPlayerAtHospital(pid, true)
            end
        end)
        return true, hospital
    end
    local now = os.time()
    local entry = {
        downedAt = now,
        canRespawnAt = now + DeathRespawnConfig.respawnTimerSecs,
        bleedoutAt = now + DeathRespawnConfig.bleedoutTimerSecs,
        hospital = hospital,
        generation = gen,
    }
    downedPlayers[pid] = entry
    SetStateBag("player:" .. tostring(pid), "player:recoveryPending", true, true)
    SetStateBag("player:" .. tostring(pid), "player:recoveryGen", gen, true)
    SetStateBag("player:" .. tostring(pid), "player:downed", true, true)
    TriggerClientEvent("cta:death:downed", pid, {
        respawnTimerSecs = DeathRespawnConfig.respawnTimerSecs,
        bleedoutTimerSecs = DeathRespawnConfig.bleedoutTimerSecs,
        canRespawnAt = entry.canRespawnAt,
        bleedoutAt = entry.bleedoutAt,
        serverNow = now,
        hospitalLabel = hospital.label,
        generation = gen,
    })
    -- Send EMS distress ping with coordinates ONLY to EMS/admin responders and the downed patient (never -1).
    if IsFiniteDeathCoord(x) and IsFiniteDeathCoord(y) and IsFiniteDeathCoord(z) then
        local distress = {
            patientId = pid,
            x = x,
            y = y,
            z = z,
            hospitalLabel = hospital.label,
        }
        TriggerClientEvent("cta:death:emsDistress", pid, distress)
        entry.distressBucket = GetPlayerRoutingBucket(pid)
        trackDistress(pid, pid)
        for _, rawTarget in ipairs(GetPlayers()) do
            local target = parsePlayerId(rawTarget)
            if target and target ~= pid then
                local patients = pendingDistress[target] or {}
                patients[pid] = distress
                pendingDistress[target] = patients
            end
        end
    end
    TriggerClientEvent(
        "cta:ui:chatMessage",
        pid,
        "Medical",
        "You are incapacitated. Wait for EMS (/revive) or use /respawn in "
            .. tostring(DeathRespawnConfig.respawnTimerSecs)
            .. "s."
    )
    return true, entry
end

local function revivePlayer(medicSrc, targetPlayerId, fromCpr)
    if not hasMedicalPermission(medicSrc) then
        return false, "missing EMS/admin revive permission (medical.revive)"
    end
    local targetPid = parsePlayerId(targetPlayerId)
    if targetPid == nil then
        return false, "invalid target player id"
    end
    if downedPlayers[targetPid] == nil then
        return false, "target player is not downed"
    end
    -- Apply self-revive, alive-medic, same-bucket, and 8 m proximity checks to ALL non-admin
    -- `medical.revive` callers (including `/revive` command); only console (`src == 0`) or
    -- `admin.revive` may bypass physical proximity (`SEC-MED-06`).
    local enforcePhysicalChecks = fromCpr == true or not hasAdminRevivePermission(medicSrc)
    if enforcePhysicalChecks then
        local medicPid = parsePlayerId(medicSrc)
        if medicPid == nil then
            return false, "invalid medic id"
        end
        if medicPid == targetPid then
            return false, "cannot revive yourself"
        end
        if downedPlayers[medicPid] ~= nil then
            return false, "cannot revive while incapacitated"
        end
        if GetPlayerRoutingBucket(medicPid) ~= GetPlayerRoutingBucket(targetPid) then
            return false, "revive requires the same instance."
        end
        if not isNearForCpr(medicPid, targetPid) then
            return false, "too far from patient to revive (must be within 8m)"
        end
    end
    local gen = downedPlayers[targetPid].generation or (recoveryGenerations[targetPid] or 0)
    clearDownedState(targetPid)
    if type(RevivePlayer) == "function" then
        RevivePlayer(targetPid, 100.0)
    end
    TriggerClientEvent("cta:death:revived", targetPid, { by = medicSrc, generation = gen })
    TriggerClientEvent("cta:ui:chatMessage", targetPid, "Medical", "You have been revived by medical personnel.")
    return true, "revived #" .. tostring(targetPid)
end

local function requestRevive(src, target, fromCpr)
    local ok, msg = revivePlayer(src, target, fromCpr)
    local pid = parsePlayerId(src)
    if pid ~= nil then
        TriggerClientEvent("cta:ui:chatMessage", pid, "Medical", ok and msg or ("[DENIED] " .. tostring(msg)))
    end
end

-- CPR completes asynchronously. Use the actual sender and recheck both players' current world.
RegisterNetEvent("cta:death:requestRevive", function(target)
    local src = parsePlayerId(source)
    if src == nil then
        return
    end
    if type(lib) == "table" and type(lib.throttle) == "function" and not lib.throttle("death:revive", src, 3, 0.5) then
        return
    end
    local targetPid = parsePlayerId(target)
    if targetPid == nil then
        return
    end
    requestRevive(src, targetPid, true)
end)

-- EMS/Admin /revive <player_id>
RegisterCommand("revive", function(src, args)
    local target = parsePlayerId(args and args[1])
    if target == nil then
        local pid = parsePlayerId(src)
        if pid ~= nil then
            TriggerClientEvent("cta:ui:chatMessage", pid, "Medical", "Usage: /revive <player_id>")
        end
        return
    end
    requestRevive(src, target)
end, false)

-- /respawn : respects RP respawn countdown unless freeroam instant-respawn mode is active.
RegisterCommand("respawn", function(src, _args)
    local pid = parsePlayerId(src)
    if pid == nil then
        return
    end
    local ok, res = respawnPlayerAtHospital(pid, false)
    if not ok then
        TriggerClientEvent("cta:ui:chatMessage", pid, "Medical", "[WAIT] " .. tostring(res))
    end
end, false)

RegisterNetEvent("cta:death:requestRespawn", function()
    local pid = parsePlayerId(source)
    if pid ~= nil then
        if type(lib) == "table" and type(lib.throttle) == "function" and not lib.throttle("death:respawn", pid, 3, 0.5) then
            return
        end
        local ok, res = respawnPlayerAtHospital(pid, false)
        if not ok then
            TriggerClientEvent("cta:ui:chatMessage", pid, "Medical", "[WAIT] " .. tostring(res))
        end
    end
end)

AddEventHandler("playerDied", function(playerId, a, b, c, d, e)
    local pid = parsePlayerId(playerId) or parsePlayerId(source)
    if pid ~= nil and revivedElsewhere(pid, downedPlayers[pid]) then
        clearDownedState(pid)
    end
    -- An engine report can arrive after the server death. Keep the first timer and alerts.
    if pid ~= nil and downedPlayers[pid] == nil then
        -- Support both V2.2 6-arg `(victimId, killerId, weaponHash, x, y, z)` and legacy 4-arg `(playerId, x, y, z)`.
        local x, y, z
        if d ~= nil and e ~= nil then
            x, y, z = tonumber(c), tonumber(d), tonumber(e)
        else
            x, y, z = tonumber(a), tonumber(b), tonumber(c)
        end
        markPlayerDowned(pid, x, y, z)
    end
end)

local lastBleedoutCheckUnix = 0

OnTick(function(_dtMs)
    if not DeathRespawnConfig.enabled or not DeathRespawnConfig.rpDownedStateEnabled then
        dispatchDistress()
        return
    end
    if next(downedPlayers) ~= nil then
        local now = os.time()
        if now ~= lastBleedoutCheckUnix then
            lastBleedoutCheckUnix = now
            local expired = {}
            for pid, entry in pairs(downedPlayers) do
                if entry.bleedoutAt and now >= entry.bleedoutAt then
                    expired[#expired + 1] = pid
                end
            end
            for i = 1, #expired do
                respawnPlayerAtHospital(expired[i], true)
            end
        end
    end
    dispatchDistress()
end)

-- A restart during the freeroam delay drops its timer: release the server-only claim, or the
-- Rust fallback would never respawn that player again.
AddEventHandler("onResourceStop", function(resName)
    if resName ~= "americasm-death-respawn" then
        return
    end
    for pid, entry in pairs(downedPlayers) do
        SetStateBag("player:" .. tostring(pid), "death:respawnPending", false, false)
        SetStateBag("player:" .. tostring(pid), "player:recoveryPending", false, true)
        SetStateBag("player:" .. tostring(pid), "player:downed", false, true)
        TriggerClientEvent("cta:death:respawnCancelled", pid, {
            generation = (entry and entry.generation) or (recoveryGenerations[pid] or 0),
        })
    end
    downedPlayers = {}
    pendingDistress = {}
    activeDistress = {}
    nextResponder, nextPatient = nil, nil
    pendingClears = {}
end)

AddEventHandler("playerDropped", function(playerId)
    local pid = parsePlayerId(playerId) or parsePlayerId(source)
    if pid ~= nil then
        pendingDistress[pid] = nil
        activeDistress[pid] = nil
        pendingClears[pid] = nil
        cancelDistress(pid)
        downedPlayers[pid] = nil
        recoveryGenerations[pid] = nil
    end
end)

exports("IsDowned", function(src)
    local pid = parsePlayerId(src)
    -- A freeroam death only waits for its hospital respawn (no `downedAt`): not downed.
    local entry = pid ~= nil and downedPlayers[pid] or nil
    return entry ~= nil and entry.downedAt ~= nil
end)

exports("IsRecoveryPending", function(src)
    local pid = parsePlayerId(src)
    return pid ~= nil and downedPlayers[pid] ~= nil
end)

exports("GetRecoveryGeneration", function(src)
    local pid = parsePlayerId(src)
    return (pid ~= nil and recoveryGenerations[pid]) or 0
end)

exports("GetDownedTimers", function(src)
    local pid = parsePlayerId(src)
    local entry = pid ~= nil and downedPlayers[pid] or nil
    if entry == nil or entry.downedAt == nil then
        return nil
    end
    local now = os.time()
    return {
        respawnSecsLeft = math.max(0, (entry.canRespawnAt or now) - now),
        bleedoutSecsLeft = math.max(0, (entry.bleedoutAt or now) - now),
        generation = entry.generation or 0,
    }
end)

-- Mutating exports refuse calls from untrusted third-party resources unless operator-listed
-- in DeathRespawnConfig.trustedExportCallers (`SEC-LOW-02`).
local function isTrustedExportCaller(exportName)
    local invoker = type(GetInvokingResource) == "function" and GetInvokingResource() or nil
    if invoker == nil or invoker == GetCurrentResourceName() then
        return true
    end
    local trusted = DeathRespawnConfig.trustedExportCallers
    if type(trusted) == "table" then
        for i = 1, #trusted do
            if trusted[i] == invoker then
                return true
            end
        end
    end
    print("[americasm-death-respawn] refused " .. tostring(exportName) .. " from untrusted resource '" .. tostring(invoker) .. "'")
    return false
end

exports("MarkDowned", function(src, x, y, z)
    if not isTrustedExportCaller("MarkDowned") then
        return { ok = false, result = "untrusted caller" }
    end
    local ok, res = markPlayerDowned(src, x, y, z)
    return { ok = ok, result = res }
end)

exports("RevivePlayer", function(medicSrc, targetSrc)
    if medicSrc == 0 and not isTrustedExportCaller("RevivePlayer(console)") then
        return { ok = false, message = "console revive cannot be invoked by this resource" }
    end
    local ok, msg = revivePlayer(medicSrc, targetSrc)
    return { ok = ok, message = msg }
end)

exports("RespawnPlayer", function(src, forceInstant)
    if not isTrustedExportCaller("RespawnPlayer") then
        return { ok = false, result = "untrusted caller" }
    end
    local ok, res = respawnPlayerAtHospital(src, forceInstant == true)
    return { ok = ok, result = res }
end)

exports("SetRpDownedEnabled", function(enabled)
    if not isTrustedExportCaller("SetRpDownedEnabled") then
        return DeathRespawnConfig.rpDownedStateEnabled
    end
    DeathRespawnConfig.rpDownedStateEnabled = (enabled == true)
    if not DeathRespawnConfig.rpDownedStateEnabled then
        pendingDistress = {}
    end
    GlobalState.rp_downed_state_enabled = DeathRespawnConfig.rpDownedStateEnabled
    return DeathRespawnConfig.rpDownedStateEnabled
end)

exports("IsDownedStateEnabled", function()
    return DeathRespawnConfig.enabled == true and DeathRespawnConfig.rpDownedStateEnabled == true
end)

exports("SetEnabled", function(enabled)
    if not isTrustedExportCaller("SetEnabled") then
        return DeathRespawnConfig.enabled
    end
    DeathRespawnConfig.enabled = (enabled == true)
    if not DeathRespawnConfig.enabled then
        pendingDistress = {}
    end
    GlobalState.death_respawn_addon_enabled = DeathRespawnConfig.enabled
    return DeathRespawnConfig.enabled
end)

AddEventHandler("onResourceStart", function(resName)
    if resName == "americasm-death-respawn" then
        GlobalState.death_respawn_addon_enabled = DeathRespawnConfig.enabled
        GlobalState.rp_downed_state_enabled = DeathRespawnConfig.rpDownedStateEnabled
        print("americasm-death-respawn v2 ready (downed state " .. (DeathRespawnConfig.rpDownedStateEnabled and "on" or "off") .. ", hospital respawn)")
    end
end)
