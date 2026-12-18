local catalogues, categories = {}, {}
for _, name in ipairs(Shop.categories) do categories[name] = true end

local function hex(s, length)
    return type(s) == "string" and #s == length and s:match("^[0-9A-F]+$") ~= nil
end

local function register(model, category, hash, label)
    if not hex(model, 16) or not categories[category] or not hex(hash, 8) or hash == "00000000"
        or type(label) ~= "string" or not label:find("%S") or #label > 32 then return false end
    local parts = catalogues[model] or {}
    if parts[hash] and parts[hash].category ~= category then return false end
    parts[hash] = { category = category, label = label }
    catalogues[model] = parts
    return true
end
exports("RegisterTuningPart", register)

local function items(raw)
    if type(raw) ~= "string" or #raw > 512 or #raw % 8 ~= 0 or raw:find("[^0-9A-F]") then return end
    local set = {}
    for hash in raw:gmatch("........") do
        if hash == "00000000" or set[hash] then return end
        set[hash] = true
    end
    return set
end

local function failure(message)
    return { ok = false, error = message }
end

local function plan(model, fitted, choices, previous)
    local current, old = items(fitted), items(previous or "")
    local disabled = type(choices) == "table" and items(choices.disabled == nil and "" or choices.disabled)
    if not current or not old or not disabled then return failure("Invalid parts list") end
    local parts = catalogues[model] or {}
    local remove, add = {}, {}
    for hash in pairs(disabled) do
        if parts[hash] or not (current[hash] or old[hash]) then return failure("Unknown fitted part") end
    end
    for category, hash in pairs(choices) do
        if category ~= "disabled" then
            if not categories[category] or (hash ~= "-" and
                (not parts[hash] or parts[hash].category ~= category)) then return failure("Invalid option") end
            if hash ~= "-" and not current[hash] then add[#add+1] = hash end
        end
    end
    for hash in pairs(current) do
        local selected = parts[hash] and choices[parts[hash].category]
        if disabled[hash] or (selected and selected ~= hash) then remove[#remove+1] = hash end
    end
    for hash in pairs(old) do
        if not disabled[hash] and not current[hash] and not parts[hash] then add[#add+1] = hash end
    end
    local count = #fitted // 8 + #add - #remove
    if count > 64 then return failure("Remove another part first") end
    return { ok = true, remove = table.concat(remove), add = table.concat(add), count = count }
end
exports("PlanTune", plan)

local function encode(choices)
    local fields = {}
    for i, name in ipairs(Shop.categories) do fields[i] = choices[name] or "" end
    fields[#fields+1] = choices.disabled or ""
    return table.concat(fields, ":")
end

local function decode(raw)
    local choices, index = {}, 1
    for value in (raw .. ":"):gmatch("([^:]*):") do
        if value ~= "" then choices[Shop.categories[index] or "disabled"] = value end
        index = index + 1
    end
    return choices
end

local function request(src, id, action, choices)
    local car = Shop.driver(src)
    if not car or car.id ~= id or (action ~= "load" and not car.near) then
        return failure("Park in the tuning bay as driver of a plated car")
    end
    local owner = GetPlayerIdentifier(src)
    if not owner or owner == "" then return failure("Waiting for player identity") end
    local key = owner .. ":" .. car.model .. ":" .. car.plate
    local saved = GetResourceKvpString(key)
    if action == "load" and not saved then return { ok = true, add = "", remove = "" } end
    local raw = GetStateBag("entity:" .. car.net, "entity:look")
    if type(raw) ~= "string" or #raw < 5 or #raw > 261 or #raw % 4 ~= 1 or raw:byte() ~= 1 then
        return failure("Waiting for car appearance")
    end
    local fitted = {}
    for i = 6, #raw, 4 do fitted[#fitted+1] = ("%08X"):format(string.unpack("<I4", raw, i)) end
    local packed = table.concat(fitted)
    if not items(packed) then return failure("Invalid vehicle appearance") end
    local prior = decode(saved or "")
    if action == "open" then
        return { ok = true, parts = catalogues[car.model] or {}, fitted = packed, choices = prior }
    end
    if action == "load" then choices = prior end
    local diff = plan(car.model, packed, choices, prior.disabled)
    if not diff.ok then return diff end
    if diff.count == 0 and string.unpack("<I4", raw, 2) == 0 then return failure("Keep at least one part") end
    if action == "save" then
        local ok = pcall(SetResourceKvp, key, encode(choices))
        if not ok then return failure("Could not save this build") end
    end
    return diff
end

lib.callback.register("tuning:open", function(src, id) return request(src, id, "open") end)
lib.callback.register("tuning:load", function(src, id) return request(src, id, "load") end)
lib.callback.register("tuning:save", function(src, id, choices) return request(src, id, "save", choices) end)
