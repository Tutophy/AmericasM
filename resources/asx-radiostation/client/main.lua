-- asx-radiostation client.
--
-- Puts the server's own 24/7 station on the radio wheel; players pick it like any other.
-- With the client's car radio sync on, everyone in and around that car hears it too.

-- Named again once the client is running: a call made while the resource loads can come
-- before the game is ready for it.
local function nameStation()
    if not SetCustomRadioStation(RadioConfig.Name, RadioConfig.Url, RadioConfig.Volume, RadioConfig.Picture) then
        print("asx-radiostation: the station name, address or picture in shared/config.lua is not valid")
        return false
    end
    return true
end

-- The shipped placeholder address is not a stream: leave the wheel alone until the owner sets one.
local placeholder = type(RadioConfig.Url) == "string" and RadioConfig.Url:find("://example.com/", 1, true) ~= nil

if not placeholder and nameStation() then
    CreateThread(function()
        Wait(2000)
        nameStation()
    end)
end
