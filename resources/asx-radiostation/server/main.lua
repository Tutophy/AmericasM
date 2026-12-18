-- asx-radiostation server: the station for other resources.

-- The car radio state bag holds the playing station's name hash; this is the server's own.
local RADIO_KEY = "entity:radio"
local STATION_HASH = 0xAFFC8696 -- joaat("americasm_radio_custom")

if type(RadioConfig.Url) == "string" and RadioConfig.Url:find("://example.com/", 1, true) then
    print("asx-radiostation: set Url in shared/config.lua to your station's stream; the station stays off the radio wheel until then")
end

exports("GetStation", function()
    return { name = RadioConfig.Name, url = RadioConfig.Url }
end)

exports("IsVehiclePlayingStation", function(netId)
    netId = math.tointeger(netId)
    if netId == nil or netId <= 0 then
        return false
    end
    return GetStateBag("entity:" .. netId, RADIO_KEY) == STATION_HASH
end)
