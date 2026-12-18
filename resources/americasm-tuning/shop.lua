Shop = {
    x = -5311.0, y = 3414.9, z = 65.4, radius = 12,
    categories = { "mods", "colours", "wheels", "neon", "livery" }
}

function Shop.driver(src)
    local net, seat = GetPlayerVehicle(src)
    if seat ~= 0 or net <= 0 then return end
    local car = GetVehicleState(net)
    if not car then return end
    local plate = GetStateBag("entity:" .. net, "veh:plate")
    if type(plate) ~= "string" or #plate > 16 or not plate:find("%S") then return end
    local model = ("%016X"):format(car.model)
    local distance2 = (car.x - Shop.x)^2 + (car.y - Shop.y)^2 + (car.z - Shop.z)^2
    return { net = net, model = model, plate = plate, near = distance2 <= Shop.radius^2,
        id = net .. ":" .. model .. ":" .. plate }
end
