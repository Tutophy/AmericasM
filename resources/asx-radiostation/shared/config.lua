-- asx-radiostation settings: the server's own 24/7 station on the game's radio wheel.
--
-- `Url` is a live internet stream (http or https, MP3 or AAC). Every player tunes in to the
-- same live stream, so everyone in and around a car hears the same moment. Only use a stream
-- you may play to your players.
RadioConfig = {
    -- Name on the radio wheel.
    Name = "Server Radio",
    -- Picture on the radio wheel: a PNG of this resource, listed under [stream] assets in
    -- resource.toml. Square works best; it is cropped to a square and scaled to 256 x 256.
    Picture = "media/station.png",
    -- The live stream: replace this placeholder with your station's stream address.
    Url = "https://example.com/live.mp3",
    -- Volume, 0.0 to 1.0, on top of each player's own radio volume.
    Volume = 0.8,
}
