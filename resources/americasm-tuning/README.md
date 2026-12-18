# Tuning shop

Start `americasm-lib` and `americasm-compat-fivem`, then `ensure americasm-tuning`.
Drive a plated car to Truck Route Parking and run `/tune` within 12 metres of
the marker. Uncheck fitted parts to remove them or check them again to restore
them. Save while seated as driver. Esc cancels without changing the car.

The server reads the current car's version 1 `entity:look` and saves selections
in resource KVP by player identity, model and plate. Use unique, stable plates.
The driver applies the difference on save and on entering the car again.
The existing car look sync publishes it to other players. Allow a sync interval
before leaving the seat. The preset stays intact.

Fitted hashes do not identify their category. No model-specific recipes have
been verified for distribution. A trusted server resource can call
`exports["americasm-tuning"]:RegisterTuningPart(model, category, hash, label)`
after each start to register tested parts. Use uppercase hexadecimal strings
without a prefix (16 digits for the model, 8 for the item), and one of
`mods`, `colours`, `wheels`, `neon` or `livery`. Register mutually exclusive
alternatives in each category. Categories without entries stay hidden.
