-- Characters: list, create, delete, load (select), logout and the periodic save.

ASXChars = {}

local CITIZEN_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
local SKIN_INT_KEYS = { "hair", "hairColor", "beard", "eyebrows", "top", "pants", "shoes", "accessories", "hat", "glasses", "undershirt" }

local function randomCitizenId()
    local out = {}
    for i = 1, 8 do
        local n = math.random(#CITIZEN_CHARS)
        out[i] = CITIZEN_CHARS:sub(n, n)
    end
    return table.concat(out)
end

local function randomPhone()
    return ("%03d-%04d"):format(math.random(200, 999), math.random(0, 9999))
end

--- Keeps only appearance fields the platform accepts. Returns a table or nil.
function ASXChars.cleanSkin(skin)
    if type(skin) ~= "table" then
        return nil
    end
    local out, any = {}, false
    if type(skin.model) == "string" and #skin.model <= 64 and skin.model:match("^[%w_]+$") then
        out.model, any = skin.model, true
    end
    for _, k in ipairs(SKIN_INT_KEYS) do
        local v = math.tointeger(tonumber(skin[k]))
        if v ~= nil and v >= 0 and v <= 4096 then
            out[k], any = v, true
        end
    end
    return any and out or nil
end

local function defaultSkin(sex)
    return {
        model = sex == "f" and "0x7993ed5ca8978529" or "0x682f75490eda43fb",
        hair = 1,
        hairColor = 1,
        beard = 0,
        eyebrows = 1,
        top = 1,
        pants = 1,
        shoes = 1,
        accessories = 0,
        hat = 0,
        glasses = 0,
        undershirt = 0,
    }
end

local function decodeTable(text)
    local v = ASXJson.decode(text)
    return type(v) == "table" and v or nil
end

local function maxSlotsFor(identifier)
    local custom = MySQL.scalar.await("SELECT max_slots FROM asx_users WHERE identifier = ?", { identifier })
    return math.tointeger(tonumber(custom)) or ASXConfig.maxSlots
end

local function upsertUserStep(src, identifier)
    local name = type(GetPlayerName) == "function" and tostring(GetPlayerName(src) or "") or ""
    local now = ASX.now()
    return {
        query = "INSERT INTO asx_users (identifier, display_name, created_at, last_seen) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE display_name = VALUES(display_name), last_seen = VALUES(last_seen)",
        values = { identifier, name:sub(1, 64), now, now },
    }
end

local function upsertUser(src, identifier)
    local step = upsertUserStep(src, identifier)
    MySQL.query.await(step.query, step.values)
end

--- Character cards for a player's identity: { maxSlots, characters = { ... } }.
--- The nearest named place to a saved position, or nil when none is close.
local function placeOf(position)
    local p = type(position) == "string" and decodeTable(position) or nil
    local x, y, z = p and tonumber(p.x), p and tonumber(p.y), p and tonumber(p.z)
    if not (x and y and z) then
        return nil
    end
    local best, bestD = nil, (ASXConfig.placeRadius or 60) ^ 2
    for _, place in ipairs(ASXConfig.places or {}) do
        local d = (place.x - x) ^ 2 + (place.y - y) ^ 2 + (place.z - z) ^ 2
        if d <= bestD then
            best, bestD = place.label, d
        end
    end
    return best
end

local function list(src, identifier)
    upsertUser(src, identifier)
    local rows = MySQL.query.await(
        "SELECT citizenid, slot, firstname, lastname, dob, sex, job, job_grade, cash, bank, playtime, last_played, position FROM asx_characters WHERE identifier = ? ORDER BY slot",
        { identifier }
    ) or {}
    local list = {}
    for i, r in ipairs(rows) do
        local job = ASXJobs.resolve(r.job, r.job_grade, false)
        list[i] = {
            citizenid = r.citizenid,
            slot = r.slot,
            firstname = r.firstname,
            lastname = r.lastname,
            dob = r.dob,
            sex = r.sex,
            job = job and job.label or r.job,
            grade = job and job.grade_label or "",
            cash = r.cash,
            bank = r.bank,
            playtime = r.playtime,
            lastPlayed = r.last_played,
            hasPosition = r.position ~= nil,
            place = placeOf(r.position),
        }
    end
    return { maxSlots = maxSlotsFor(identifier), characters = list }
end

function ASXChars.list(src)
    local identifier = ASX.identifierOf(src)
    if identifier == nil then
        return nil, "identity unavailable"
    end
    local ok, res = ASX.protected(function()
        return true, list(src, identifier)
    end)
    if not ok then
        return nil, res
    end
    return res
end

--- Creates a character in a free slot. data: firstname, lastname, dob, sex, height, slot.
function ASXChars.create(src, data)
    local identifier = ASX.identifierOf(src)
    if identifier == nil then
        return false, "identity unavailable"
    end
    local clean, err = ASXValidate.character(data)
    if not clean then
        return false, err
    end
    return ASX.withLocks({ "user:" .. identifier }, function()
        local slot = math.tointeger(tonumber(type(data) == "table" and data.slot))
        if slot == nil or slot < 1 then
            return false, "that slot is not available"
        end
        local row = MySQL.single.await(
            "SELECT (SELECT max_slots FROM asx_users WHERE identifier = ?) AS max_slots, (SELECT COUNT(*) FROM asx_characters WHERE identifier = ? AND slot = ?) AS taken",
            { identifier, identifier, slot }
        ) or {}
        if slot > (math.tointeger(tonumber(row.max_slots)) or ASXConfig.maxSlots) then
            return false, "that slot is not available"
        end
        if (tonumber(row.taken) or 0) > 0 then
            return false, "that slot is already used"
        end
        local now = ASX.now()
        local metadata = ASXJson.encode(ASXConfig.startingMetadata)
        local m = ASXConfig.startingMoney
        for _ = 1, 6 do
            local cid = randomCitizenId()
            local ok = MySQL.transaction.await({
                upsertUserStep(src, identifier),
                {
                    query = "INSERT INTO asx_characters (citizenid, identifier, slot, firstname, lastname, dob, sex, height, phone, cash, bank, black_money, job, job_grade, metadata, skin, created_at, last_played) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
                    values = { cid, identifier, slot, clean.firstname, clean.lastname, clean.dob, clean.sex, clean.height, randomPhone(), m.cash, m.bank, m.black_money, ASXConfig.startingJob, metadata, nil, now, now },
                },
                {
                    query = "INSERT INTO asx_stashes (inv_id, kind, label, owner, max_slots, max_weight, created_at) VALUES (?, 'player', 'Pockets', ?, ?, ?, ?)",
                    values = { "player:" .. cid, cid, ASXConfig.pockets.slots, ASXConfig.pockets.weight, now },
                },
                ASX.auditStep("character.create", identifier, cid, nil, { slot = slot, name = clean.firstname .. " " .. clean.lastname }),
            })
            if ok then
                ASX.log(("character %s created for %s in slot %d"):format(cid, identifier, slot))
                return true, cid
            end
        end
        return false, "could not save the character, try again"
    end)
end

--- Deletes one of the caller's own characters. Refused while that character is loaded.
function ASXChars.delete(src, citizenid)
    local identifier = ASX.identifierOf(src)
    if identifier == nil or type(citizenid) ~= "string" or #citizenid > 12 then
        return false, "unknown character"
    end
    if ASX.byCitizen[citizenid] ~= nil then
        return false, "that character is in use"
    end
    return ASX.withLocks({ "char:" .. citizenid }, function()
        local row = MySQL.single.await("SELECT firstname, lastname FROM asx_characters WHERE citizenid = ? AND identifier = ?", { citizenid, identifier })
        if row == nil then
            return false, "unknown character"
        end
        local ok = MySQL.transaction.await({
            { query = "DELETE FROM asx_characters WHERE citizenid = ? AND identifier = ?", values = { citizenid, identifier } },
            ASX.auditStep("character.delete", identifier, citizenid, nil, { name = row.firstname .. " " .. row.lastname }),
        })
        if not ok then
            return false, "could not delete the character"
        end
        ASX.log(("character %s deleted by %s"):format(citizenid, identifier))
        return true
    end)
end

local function resolveGroup(src)
    local ok, g = pcall(function()
        return exports["americasm-permissions"]:GetGroup(src)
    end)
    if ok and type(g) == "string" then
        return ASXConfig.groupMap[g] or "user"
    end
    return "user"
end
ASXChars.resolveGroup = resolveGroup

local function placePlayer(src, row, spawn)
    if type(spawn) == "table" and tonumber(spawn.x) and tonumber(spawn.y) and tonumber(spawn.z) then
        pcall(SetPlayerCoords, src, tonumber(spawn.x), tonumber(spawn.y), tonumber(spawn.z), tonumber(spawn.heading) or 0.0)
        return
    end
    local pos = row.position and decodeTable(row.position)
    if pos and tonumber(pos.x) and tonumber(pos.y) and tonumber(pos.z) then
        pcall(SetPlayerCoords, src, pos.x, pos.y, pos.z, tonumber(pos.h) or 0.0)
        return
    end
    pcall(function()
        exports["americasm-spawnmanager"]:requestRespawn(src)
    end)
end

local function load(src, citizenid, spawn)
    local identifier = ASX.identifierOf(src)
    if identifier == nil then
        return false, "identity unavailable"
    end
    if ASX.players[src] ~= nil then
        return false, "a character is already loaded"
    end
    if type(citizenid) ~= "string" or #citizenid > 12 or ASX.byCitizen[citizenid] ~= nil then
        return false, "that character is not available"
    end
    local row = MySQL.single.await("SELECT * FROM asx_characters WHERE citizenid = ? AND identifier = ?", { citizenid, identifier })
    if row == nil then
        return false, "unknown character"
    end
    local job = ASXJobs.resolve(row.job, row.job_grade, row.job_onduty == 1)
        or ASXJobs.resolve(ASXConfig.startingJob, 0, false)
    local metadata = decodeTable(row.metadata) or {}
    for k, v in pairs(ASXConfig.startingMetadata) do
        if metadata[k] == nil then
            metadata[k] = v
        end
    end
    local now = ASX.now()
    local p = {
        source = src,
        identifier = identifier,
        citizenid = row.citizenid,
        slot = row.slot,
        firstname = row.firstname,
        lastname = row.lastname,
        dob = row.dob,
        sex = row.sex,
        height = row.height,
        phone = row.phone,
        accounts = { cash = row.cash, bank = row.bank, black_money = row.black_money },
        job = job,
        group = resolveGroup(src),
        metadata = metadata,
        playtime = row.playtime or 0,
        playtimeMark = now,
        loadedAt = now,
    }
    ASX.players[src] = p
    ASX.byCitizen[p.citizenid] = src
    -- last_played is written by the next save (interval, logout or drop), not here: a failed write
    -- after the player is registered would leave them loaded while the caller saw an error.

    if type(SetPlayerRoutingBucket) == "function" then
        pcall(SetPlayerRoutingBucket, src, 0)
    end
    local skin = defaultSkin(row.sex)
    for k, v in pairs(row.skin and ASXChars.cleanSkin(decodeTable(row.skin)) or {}) do
        skin[k] = v
    end
    if type(SetPlayerAppearance) == "function" then
        pcall(SetPlayerAppearance, src, skin)
    end
    placePlayer(src, row, spawn)

    local snap = ASX.snapshot(p)
    TriggerEvent("asx:playerLoaded", src, snap)
    TriggerClientEvent("asx:playerLoaded", src, snap)
    ASX.log(("%s loaded %s (%s %s)"):format(identifier, p.citizenid, p.firstname, p.lastname))
    return true, snap
end

--- Selects a character: loads it into memory, restores look and position, announces it.
function ASXChars.load(src, citizenid, spawn)
    local pid = ASX.pid(src)
    if pid == nil then
        return false, "invalid player"
    end
    return ASX.withLocks({ "src:" .. pid, "char:" .. tostring(citizenid) }, load, pid, citizenid, spawn)
end

--- The UPDATE that saves a player's position, metadata and playtime.
local function saveStep(p)
    local now = ASX.now()
    p.playtime = p.playtime + math.max(0, now - p.playtimeMark)
    p.playtimeMark = now
    local position = nil
    if type(GetPlayerCoords) == "function" and (type(GetPlayerRoutingBucket) ~= "function" or GetPlayerRoutingBucket(p.source) == 0) then
        local x, y, z = GetPlayerCoords(p.source)
        if tonumber(x) and tonumber(y) and tonumber(z) and not (x == 0 and y == 0 and z == 0) then
            local h = type(GetPlayerHeading) == "function" and tonumber(GetPlayerHeading(p.source)) or 0
            position = ASXJson.encode({ x = x, y = y, z = z, h = math.deg(h or 0) % 360 })
        end
    end
    local okMeta, metadata = pcall(ASXJson.encode, p.metadata)
    return {
        query = "UPDATE asx_characters SET position = COALESCE(?, position), metadata = COALESCE(?, metadata), playtime = ?, last_played = ? WHERE citizenid = ?",
        values = { position, okMeta and metadata or nil, p.playtime, now, p.citizenid },
    }
end

--- Saves every loaded character in one transaction (one per player if the batch fails).
function ASXChars.saveAll()
    local steps, players = {}, {}
    for _, p in pairs(ASX.players) do
        steps[#steps + 1] = saveStep(p)
        players[#players + 1] = p
    end
    if #steps == 0 or MySQL.transaction.await(steps) then
        return #steps
    end
    for i = 1, #steps do
        if not MySQL.transaction.await({ steps[i] }) then
            ASX.log("could not save " .. players[i].citizenid)
        end
    end
    return #steps
end

--- Saves one loaded character now. Returns true when it was written.
function ASXChars.saveOne(src)
    local p = ASX.players[src]
    if p == nil then
        return false, "no character loaded"
    end
    if not MySQL.transaction.await({ saveStep(p) }) then
        return false, "could not save"
    end
    return true
end

--- Saves and unloads the player's character. Nothing of it stays in memory afterwards.
function ASXChars.unload(src, reason)
    local p = ASX.players[src]
    if p == nil then
        return false, "no character loaded"
    end
    if not MySQL.transaction.await({ saveStep(p) }) then
        ASX.log("could not save " .. p.citizenid .. " on " .. tostring(reason))
    end
    ASX.players[src] = nil
    ASX.byCitizen[p.citizenid] = nil
    TriggerEvent("asx:playerLogout", src, p.citizenid, reason)
    if reason ~= "dropped" then
        TriggerClientEvent("asx:playerLogout", src, p.citizenid, reason)
    end
    ASX.log(("%s unloaded (%s)"):format(p.citizenid, tostring(reason)))
    return true
end
