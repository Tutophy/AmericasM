local active, busy, loaded

local function close()
    if not active then return end
    active = nil
    SendNUIMessage({ action = "close" })
    SetNuiFocus(false, false)
end

local function notify(message)
    lib.notify({ title = "Tuning", description = message, type = "inform" })
end

local function apply(car, result)
    if result.add == "" and result.remove == "" then return true end
    local handle = GetVehicleNativeHandle(car.net)
    if not handle or (handle[1] == 0 and handle[2] == 0) then return false end
    for hash in result.remove:gmatch("........") do RemoveVehicleCustomItem(handle, tonumber(hash, 16)) end
    for hash in result.add:gmatch("........") do AddVehicleCustomItem(handle, tonumber(hash, 16)) end
    return true
end

local function request(action, car, choices)
    if busy then return end
    busy = true
    CreateThread(function()
        local result = lib.callback.await("tuning:" .. action, car.id, choices)
        busy = false
        local now = Shop.driver()
        if not now or now.id ~= car.id then return end
        if type(result) ~= "table" or not result.ok then
            if action ~= "load" then notify(type(result) == "table" and result.error or "Shop unavailable") end
            return
        end
        if action == "open" then
            if not now.near then return end
            active = car.id
            result.plate, result.model, result.categories = car.plate, car.model, Shop.categories
            SendNUIMessage({ action = "open", data = result })
            SetNuiFocus(true, true)
            return
        end
        local ok, applied = pcall(apply, car, result)
        if ok and applied then
            loaded = car.id
            if action == "save" then notify("Build saved") end
        else
            loaded = nil
            if not ok then print("Tuning could not apply the build: " .. tostring(applied)) end
            if action == "save" then notify("Saved, waiting for the car to be ready") end
        end
    end)
end

local function open()
    if active or busy then return end
    local car = Shop.driver()
    if not car or not car.near then return notify("Drive a plated car to Truck Route Parking") end
    request("open", car)
end

RegisterCommand("tune", open, false)
if lib.blips then lib.blips.add({ x = Shop.x, y = Shop.y, z = Shop.z, label = "Tuning shop /tune" }) end
RegisterNUICallback("close", function(_, cb) close(); cb({}) end)
RegisterNUICallback("save", function(choices, cb)
    local car = Shop.driver()
    if active and car and car.id == active and car.near then request("save", car, choices) end
    close()
    cb({})
end)
AddEventHandler("onResourceStop", function(name)
    if name == GetCurrentResourceName() then close() end
end)

CreateThread(function()
    local retry = 0
    while true do
        Wait(500)
        local car = Shop.driver()
        if active and (not car or car.id ~= active or not car.near) then close() end
        if not car or loaded ~= car.id then loaded = nil end
        if not car then retry = 0 end
        if retry > 0 then retry = retry - 1 end
        if car and not loaded and not busy and not active and retry == 0 then
            request("load", car)
            retry = 6
        end
    end
end)
