# Built-in voice

AmericasM carries voice itself: proximity voice with loudness levels, radio channels and
one-to-one phone calls. No pma-voice or Mumble server is needed. Clients capture and encode
audio (Opus, 48 kHz) and send encrypted `VoiceFrame` packets to the game server; the server
decides who receives each frame and relays it. A client script can name up to 64 voice targets
for its own proximity voice (as with pma-voice); they hear it at any distance, but only inside the
speaker's routing bucket, and every mute, block and limit below still applies.
Nothing a client sends reaches a listener the server's own rules exclude.

## How the server routes a frame

| Mode | Who receives it | Set by |
|---|---|---|
| Proximity (`radio_freq = 0`) | Players in the speaker's routing bucket within the speaker's range: whisper 3 m, normal 12 m, shout 30 m | `voice:range` State Bag (server only) |
| Radio (`radio_freq > 0`) | Players tuned to the same channel, in any bucket at any distance. The speaker must be tuned to that channel too | `voice:radio_freq` State Bag (server only) |
| Phone call | The other party, at any distance and in any bucket, once both players' `voice:call` bags name each other | `voice:call` State Bag (server only) |

Mutes, per-listener mutes, player blocks and the per-speaker byte-rate limit apply to every mode.

The three `voice:*` keys are player State Bag keys only server scripts and admins can write; a
client that tries is rejected. `voice:range` replaces the range the client claims in each frame,
and the relayed frame carries the server's range. With no `voice:range` set the client's claim
applies, so older resources keep working.

A call that still rings carries no audio: only the caller names the callee. When the callee
answers, both name each other and audio flows both ways. Either side clearing its bag (or
leaving the server) stops audio for both.

## The `americasm-voice-ui` resource

The bundled resource sets those bags for you.

### Player commands

| Command | Does |
|---|---|
| `/voicerange whisper\|normal\|shout` | Changes the loudness level (server checks any lock) |
| `/radio <channel>` / `/radio off` / `/radio` | Joins a channel, leaves the radio, or opens the radio UI. Channels in `restrictedChannels` need a permission |
| Push-to-talk key | Talks on the tuned channel (bound as `+americasm_voice_ptt`) |
| `/call <id>` | Rings player `<id>` |
| `/answer` | Answers the call ringing for you |
| `/hangup` | Rejects or ends your call |

### Server exports

```lua
local voice = exports["americasm-voice-ui"]

voice:SetPlayerRange(src, "whisper")            -- { ok, message }
voice:SetPlayerRangeLocked(src, true, "whisper", "you are gagged")
voice:SetPlayerRadio(src, 42)                   -- 0 = leave the radio
voice:GetPlayerVoiceState(src)                  -- { rangeId, meters, radioFreq, rangeLocked, ... }

voice:StartCall(callerSrc, calleeSrc)           -- { ok, message }; "line busy" if either is in a call
voice:AcceptCall(calleeSrc)                     -- connects the call
voice:EndCall(src)                              -- hangs up / rejects, for both sides
voice:GetCall(src)                              -- { state = "idle" | "ringing" | "active", peer, outgoing }
```

A phone resource only needs these exports: ring with `StartCall`, show its own UI from the
events below, and call `AcceptCall` / `EndCall` from its buttons.

### Events

| Event | Side | Payload |
|---|---|---|
| `americasm:voice:callChanged` | server (local) | `(src, { state, peer, outgoing, reason })` for each party on every change |
| `cta:voice:callState` | client (from server) | `{ state, peer, outgoing, reason }` |
| `americasm:voice:callState` | client (local) | same, re-sent for client scripts such as phone UIs |
| `cta:voice:callStart` / `cta:voice:callAnswer` / `cta:voice:callHangup` | client to server | `(targetId)` / `()` / `()`: the player-driven call requests, rate limited |

While a call is connected the client plays the other party directly (not placed in the world)
through the `__americasm:voice:listen` local event.

### Writing the bags yourself

A resource that does not use `americasm-voice-ui` can steer routing directly:

```lua
SetStateBag("player:" .. src, "voice:range", "shout", true)
SetStateBag("player:" .. src, "voice:radio_freq", 7, true)
SetStateBag("player:" .. a, "voice:call", b, true)   -- a rings b
SetStateBag("player:" .. b, "voice:call", a, true)   -- b answers: audio flows
SetStateBag("player:" .. a, "voice:call", 0, true)   -- hang up
```

## Wire compatibility

There is no new packet or field: routing uses the existing `VoiceFrame` and State Bags. Older
clients keep working. The one client change lets a call partner's audio through after the
partner moved to another routing bucket.

## Tests

- `apps/americasm-server/tests/builtin_voice.rs`: a real server and two scripted clients on
  loopback with no audio device. They send voice packets and check who receives them: each
  loudness level in and out of range, radio members only (including after leaving or switching
  channel), call parties only after the answer and not after hang-up, and clients unable to write
  the routing bags.
- `apps/americasm-server/src/voice_router.rs` unit tests: range override and call routing.
- `resources/americasm-voice-ui/tests/voice_phone_call.test.lua`: the call state machine
  (`americasm-cli test resources/americasm-voice-ui --resources-dir resources`).

```powershell
cargo test --locked -p americasm-server --test builtin_voice
```
