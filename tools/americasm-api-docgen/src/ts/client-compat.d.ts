// The shims know peds and vehicles as numbers: a ped is the server id of its player, and a vehicle
// is a number above every ped. They cannot use the handles that natives return.

/** An entity for natives: a handle, a ped or vehicle number of the shims, or 0 for none. */
type AmericasmEntity = number | AmericasmEntityHandle;

interface AmericasmCompat {
  readonly Callback: AmericasmCompatCallback;
  readonly LocalPlayerState: AmericasmCompatStateBag;
  GetPlayerPed: typeof GetPlayerPed;
  TriggerLatentServerEvent: typeof TriggerLatentServerEvent;
  TaskPlayAnim: typeof TaskPlayAnim;
  ClearPedTasks: typeof ClearPedTasks;
}

interface AmericasmCompatCallback {
  trigger: typeof TriggerServerCallback;
  /** Call it inside a thread. */
  await: typeof AwaitServerCallback;
}

/** The local player. */
declare const LocalPlayer: AmericasmStateful;

// Players

/** The ped of the local player. */
declare function PlayerPedId(this: void): number;

/** The local player: the server id. */
declare function PlayerId(this: void): number;

/** The ped of a player, or of the local player without an id or with -1. */
declare function GetPlayerPed(this: void, playerId?: number): number;

/** The server id of a player: the same number, or the local player's for -1. */
declare function GetPlayerServerId(this: void, player: number): number;

/** The player with a server id, or -1 when this client does not know it. */
declare function GetPlayerFromServerId(this: void, serverId: number): number;

/** The players that this client knows, the local one first. */
declare function GetActivePlayers(this: void): number[];

/** Whether this client knows a player. */
declare function NetworkIsPlayerActive(this: void, player: number): boolean;

/** The player of a ped: the same number. */
declare function NetworkGetPlayerIndexFromPed(this: void, ped: number): number;

/** The name in the player's state bag, or `Player <id>`. */
declare function GetPlayerName(this: void, player: number): string;

/** Whether a player is dead, or the local player without an id or with -1. */
declare function IsPlayerDead(this: void, player?: number): boolean;

/** Always true: client scripts only run once the player is in the session. */
declare function NetworkIsSessionStarted(this: void): boolean;

/** Always false. */
declare function NetworkIsInSpectatorMode(this: void): boolean;

// Entities

/** Whether an entity is a known player's ped or a known vehicle. */
declare function DoesEntityExist(this: void, entity: number): boolean;

/** 1 for a ped, 2 for a vehicle, or 0. */
declare function GetEntityType(this: void, entity: number): number;

/** The model key of a vehicle, or 0 for any other entity. */
declare function GetEntityModel(this: void, entity: number): number;

/** Whether an entity is a known player's ped. */
declare function IsEntityAPed(this: void, entity: number): boolean;

/** Whether an entity is a known vehicle. */
declare function IsEntityAVehicle(this: void, entity: number): boolean;

/** The position of a ped or vehicle. */
declare function GetEntityCoords(this: void, entity: number, isAlive?: boolean): AmericasmVector3;

/** The heading in degrees, 0 to 360. */
declare function GetEntityHeading(this: void, entity: number): number;

/** The rotation in degrees. Only `z`, the heading, is ever set. */
declare function GetEntityRotation(
  this: void,
  entity: number,
  rotationOrder?: number
): AmericasmVector3;

/** The direction that an entity faces, with length 1. */
declare function GetEntityForwardVector(this: void, entity: number): AmericasmVector3;

/** The world position at an offset from a ped: `x` to its right, `y` ahead and `z` up. */
declare function GetOffsetFromEntityInWorldCoords(
  this: void,
  entity: number,
  x: number,
  y: number,
  z: number
): AmericasmVector3;

/** The speed in metres per second. A ped in a vehicle has the speed of the vehicle. */
declare function GetEntitySpeed(this: void, entity: number): number;

/** The velocity of a ped in metres per second, measured between calls. */
declare function GetEntityVelocity(this: void, entity: number): AmericasmVector3;

/** The health of a player's ped. */
declare function GetEntityHealth(this: void, entity: number): number;

/** Always 200. */
declare function GetEntityMaxHealth(this: void, entity: number): number;

/** Whether an entity is dead. */
declare function IsEntityDead(this: void, entity: number): boolean;

/**
 * Finds the topmost surface at a position, which is the roof when the position is indoors.
 * `isFound` is false where the world is not loaded.
 */
declare function GetGroundZFor_3dCoord(
  this: void,
  x: number,
  y: number,
  z: number,
  isWaterIgnored?: boolean
): LuaMultiReturn<[isFound: boolean, groundZ: number]>;

/** The known vehicles for `CVehicle`, the known players' peds for `CPed`, otherwise nothing. */
declare function GetGamePool(this: void, pool: string): number[];

// Peds

/** Whether a ped belongs to a player. */
declare function IsPedAPlayer(this: void, ped: number): boolean;

/** Whether a ped is dead. */
declare function IsPedDeadOrDying(this: void, ped: number, isMeleeChecked?: boolean): boolean;

/** The same as `IsPedDeadOrDying`. */
declare const IsPedFatallyInjured: typeof IsPedDeadOrDying;

/** Whether a ped is in no vehicle. */
declare function IsPedOnFoot(this: void, ped: number): boolean;

/**
 * Plays one clip on the local player. The ped.anim facet shares it with nearby players.
 * Supports blend-in speed, duration in milliseconds (-1 until stopped), and the engine's
 * loop, blend-out and upper-body flags. Dictionary and clip names take 1–63 visible ASCII bytes.
 */
declare function TaskPlayAnim(
  this: void,
  ped: number,
  dictionary: string,
  clip: string,
  blendInSpeed?: number,
  blendOutSpeed?: number,
  duration?: number,
  flag?: number,
  playbackRate?: number,
  isXLocked?: boolean,
  isYLocked?: boolean,
  isZLocked?: boolean
): boolean;

/** Stops the animation of the local player's ped. */
declare function ClearPedTasks(this: void, ped?: number): boolean;

/** The same as `ClearPedTasks`. */
declare const ClearPedTasksImmediately: typeof ClearPedTasks;

/** Stops the animation of the local player's ped, whichever it is. */
declare function StopAnimTask(
  this: void,
  ped: number,
  dictionary?: string,
  clip?: string,
  blendOutSpeed?: number
): boolean;

/** Changes the local player's model and saves it. The server can refuse it. */
declare function SetPlayerModel(this: void, player: number, model: number | string): boolean;

/** Changes a clothing slot of the local player and saves it. The server can refuse it. */
declare function SetPedComponentVariation(
  this: void,
  ped: number,
  componentId: number,
  drawableId: number,
  textureId?: number,
  paletteId?: number
): boolean;

/** Changes a head overlay of the local player and saves it. The server can refuse it. */
declare function SetPedHeadOverlay(
  this: void,
  ped: number,
  overlayId: number,
  index: number,
  opacity?: number
): boolean;

/** Changes the hair color of the local player and saves it. The server can refuse it. */
declare function SetPedHairColor(
  this: void,
  ped: number,
  colorId: number,
  highlightColorId?: number
): boolean;

// Weapons

/** The weapon in the local player's hands. Other players always have `WEAPON_UNARMED`. */
declare function GetSelectedPedWeapon(this: void, ped: number): number;

/** Whether the local player holds a weapon, and which. */
declare function GetCurrentPedWeapon(
  this: void,
  ped: number,
  p2?: boolean
): LuaMultiReturn<[isArmed: boolean, weaponHash: number]>;

/**
 * Whether the local player holds a weapon of some kinds.
 * @param flags - The sum of 1 for melee, 2 for explosives and 4 for other guns. 7 by default.
 */
declare function IsPedArmed(this: void, ped: number, flags?: number): boolean;

/** Whether the local player owns a weapon. A GTA V name matches any weapon of the same kind. */
declare function HasPedGotWeapon(
  this: void,
  ped: number,
  weapon: number | string,
  p2?: boolean
): boolean;

/** Draws a weapon that the local player owns. `WEAPON_UNARMED` puts the weapon away. */
declare function SetCurrentPedWeapon(
  this: void,
  ped: number,
  weapon: number | string,
  isEquippedNow?: boolean
): void;

// Vehicles

/** Whether a ped is in a vehicle. */
declare function IsPedInAnyVehicle(this: void, ped: number, isGettingIn?: boolean): boolean;

/** The same as `IsPedInAnyVehicle`. */
declare const IsPedSittingInAnyVehicle: typeof IsPedInAnyVehicle;

/** Whether a ped is in a certain vehicle. */
declare function IsPedInVehicle(
  this: void,
  ped: number,
  vehicle: number,
  isGettingIn?: boolean
): boolean;

/** The same as `IsPedInVehicle`. */
declare const IsPedSittingInVehicle: typeof IsPedInVehicle;

/**
 * The vehicle of a ped, or 0.
 * @param isLastVehicle - On foot, gives the vehicle that the local player left last.
 */
declare function GetVehiclePedIsIn(this: void, ped: number, isLastVehicle?: boolean): number;

/** The vehicle of a ped, or 0. */
declare function GetVehiclePedIsUsing(this: void, ped: number): number;

/** The ped in a seat, or 0. Seat -1 is the driver, 0 the front passenger. */
declare function GetPedInVehicleSeat(this: void, vehicle: number, seat: number): number;

/** Whether nobody sits in a seat of a known vehicle. */
declare function IsVehicleSeatFree(this: void, vehicle: number, seat: number): boolean;

/** The number of players in a vehicle, without the driver. */
declare function GetVehicleNumberOfPassengers(this: void, vehicle: number): number;

/**
 * The nearest known vehicle within a radius in metres, or 0.
 * @param model - 0 for any model.
 */
declare function GetClosestVehicle(
  this: void,
  x: number,
  y: number,
  z: number,
  radius: number,
  model?: number | string,
  flags?: number
): number;
/**
 * The nearest known vehicle within a radius in metres, or 0.
 * @param model - 0 for any model.
 */
declare function GetClosestVehicle(
  this: void,
  position: vector3,
  radius: number,
  model?: number | string,
  flags?: number
): number;

/** Whether a known vehicle is within a radius in metres. */
declare function IsAnyVehicleNearPoint(
  this: void,
  x: number,
  y: number,
  z: number,
  radius: number
): boolean;
/** Whether a known vehicle is within a radius in metres. */
declare function IsAnyVehicleNearPoint(this: void, position: vector3, radius: number): boolean;

/** Whether a vehicle has a certain model. */
declare function IsVehicleModel(this: void, vehicle: number, model: number | string): boolean;

/** The plate that the server set, or an empty string. */
declare function GetVehicleNumberPlateText(this: void, vehicle: number): string;

/** Not supported: prints a warning once. Set plates on the server. */
declare function SetVehicleNumberPlateText(this: void, vehicle: number, text: string): void;

/** The display name of a vehicle model. */
declare function GetDisplayNameFromVehicleModel(this: void, model: number | string): string;

/** The fuel of a vehicle in percent, 0 to 100. */
declare function GetVehicleFuelLevel(this: void, vehicle: AmericasmEntity): number;

/** Sets the fuel of a vehicle in percent. Every client gets it when the local player drives. */
declare function SetVehicleFuelLevel(this: void, vehicle: AmericasmEntity, level: number): void;

/** Keeps the fuel above a level in percent: 100 is endless fuel, 0 turns it off. */
declare function SetVehicleMinFuelLevel(this: void, vehicle: AmericasmEntity, level: number): void;

// Network

/** The network id of an entity, or 0. */
declare function NetworkGetNetworkIdFromEntity(this: void, entity: number): number;

/** The entity with a network id, or 0. */
declare function NetworkGetEntityFromNetworkId(this: void, netId: number): number;

/** Whether an entity with a network id is known. */
declare function NetworkDoesNetworkIdExist(this: void, netId: number): boolean;

/** The same as `NetworkDoesNetworkIdExist`. */
declare const NetworkDoesEntityExistWithNetworkId: typeof NetworkDoesNetworkIdExist;

/** The network id of a vehicle, or 0. */
declare function VehToNet(this: void, vehicle: number): number;

/** The vehicle with a network id, or 0. */
declare function NetToVeh(this: void, netId: number): number;

/** The network id of a ped, or 0. */
declare function PedToNet(this: void, ped: number): number;

/** The ped with a network id, or 0. */
declare function NetToPed(this: void, netId: number): number;

/** Whether an entity is the local player's ped or a vehicle that the local player drives. */
declare function NetworkHasControlOfEntity(this: void, entity: number): boolean;

/** The same as `NetworkHasControlOfEntity`: control cannot be requested. */
declare const NetworkRequestControlOfEntity: typeof NetworkHasControlOfEntity;

/** Triggers a server event at once. The bandwidth limit is ignored. */
declare function TriggerLatentServerEvent(
  this: void,
  eventName: string,
  bytesPerSecond: number,
  ...args: any[]
): boolean;

/** Triggers a local event at once. The bandwidth limit is ignored. */
declare function TriggerLatentEvent(
  this: void,
  eventName: string,
  bytesPerSecond: number,
  ...args: any[]
): boolean;

// Models and animations load when they are used, so there is nothing to wait for.

/** Does nothing. */
declare function RequestModel(this: void, model: number | string): void;

/** Does nothing. */
declare function SetModelAsNoLongerNeeded(this: void, model: number | string): void;

/** Always true. */
declare function HasModelLoaded(this: void, model: number | string): boolean;

/** Always true. */
declare function IsModelInCdimage(this: void, model: number | string): boolean;

/** Always true. */
declare function IsModelValid(this: void, model: number | string): boolean;

/** Does nothing. */
declare function RequestAnimDict(this: void, dictionary: string): void;

/** Does nothing. */
declare function RemoveAnimDict(this: void, dictionary: string): void;

/** Always true. */
declare function HasAnimDictLoaded(this: void, dictionary: string): boolean;

/** Always true. */
declare function DoesAnimDictExist(this: void, dictionary: string): boolean;

// Screen

/** Fades the screen to black. */
declare function DoScreenFadeOut(this: void, milliseconds: number): void;

/** Fades the screen back in. */
declare function DoScreenFadeIn(this: void, milliseconds: number): void;

/** Whether the screen is black. */
declare function IsScreenFadedOut(this: void): boolean;

/** Whether the screen is clear. */
declare function IsScreenFadedIn(this: void): boolean;

/** Whether the screen is turning black. */
declare function IsScreenFadingOut(this: void): boolean;

/** Whether the screen is turning clear. */
declare function IsScreenFadingIn(this: void): boolean;

/**
 * Shows a marker while it is called every frame. The scale is 1 and the color 255 by default. The direction, the rotation and every argument
 * after `alpha` are ignored.
 */
declare function DrawMarker(
  this: void,
  type: number,
  x: number,
  y: number,
  z: number,
  directionX: number,
  directionY: number,
  directionZ: number,
  rotationX: number,
  rotationY: number,
  rotationZ: number,
  scaleX?: number,
  scaleY?: number,
  scaleZ?: number,
  red?: number,
  green?: number,
  blue?: number,
  alpha?: number,
  ...args: any[]
): void;

/** Always -1. */
declare function GetRenderingCam(this: void): number;

/** The heading of the camera relative to the player, in degrees. */
declare function GetGameplayCamRelativeHeading(this: void): number;

/** Turns the camera relative to the player, in degrees. */
declare function SetGameplayCamRelativeHeading(this: void, heading: number): void;

/** The pitch of the camera relative to the player, in degrees. */
declare function GetGameplayCamRelativePitch(this: void): number;

/** Tilts the camera relative to the player, in degrees. `scale` is ignored. */
declare function SetGameplayCamRelativePitch(this: void, pitch: number, scale?: number): void;

/** Sends a JSON text to the NUI page of this resource. */
declare function SendNuiMessage(this: void, message: string): boolean;

// Text commands: begin one, add its components, then end it.

/** Adds a label text, for `GetLabelText` and text commands. */
declare function AddTextEntry(this: void, label: string, text: string): void;

/** The text of a label. */
declare function GetLabelText(this: void, label: string): string;

/** Starts a notification. `label` is a label, or `STRING` to show only the components. */
declare function BeginTextCommandThefeedPost(this: void, label: string): void;

/** The same as `BeginTextCommandThefeedPost`. */
declare const SetNotificationTextEntry: typeof BeginTextCommandThefeedPost;

/** Starts a help text. `label` is a label, or `STRING` to show only the components. */
declare function BeginTextCommandDisplayHelp(this: void, label: string): void;

/** Adds a text to the current text command. */
declare function AddTextComponentSubstringPlayerName(this: void, text: string): void;

/** The same as `AddTextComponentSubstringPlayerName`. */
declare const AddTextComponentSubstringKeyboardDisplay: typeof AddTextComponentSubstringPlayerName;

/** The same as `AddTextComponentSubstringPlayerName`. */
declare const AddTextComponentSubstringWebsite: typeof AddTextComponentSubstringPlayerName;

/** Adds the text of a label to the current text command. */
declare function AddTextComponentSubstringTextLabel(this: void, label: string): void;

/** Shows the notification. Returns 0. */
declare function EndTextCommandThefeedPostTicker(
  this: void,
  isImportant?: boolean,
  isSavedToBrief?: boolean
): number;

/** The same as `EndTextCommandThefeedPostTicker`. */
declare const DrawNotification: typeof EndTextCommandThefeedPostTicker;

/** Shows the notification with the sender and subject as its title, without a picture. Returns 0. */
declare function EndTextCommandThefeedPostMessagetext(
  this: void,
  textureDictionary: string,
  textureName: string,
  isFlashing: boolean,
  iconType: number,
  sender: string,
  subject?: string
): number;

/** Shows the help text. */
declare function EndTextCommandDisplayHelp(
  this: void,
  shape?: number,
  isLooped?: boolean,
  hasSound?: boolean,
  duration?: number
): void;

/** Does nothing. */
declare function ThefeedSetNextPostBackgroundColor(this: void, color: number): void;

/** Does nothing. */
declare function ThefeedRemoveItem(this: void, notificationId: number): void;

// Clock

/** The hour of the server's clock, or 12 when the server does not control it. */
declare function GetClockHours(this: void): number;

/** The minute of the server's clock, or 0 when the server does not control it. */
declare function GetClockMinutes(this: void): number;

/** The second of the server's clock, or 0 when the server does not control it. */
declare function GetClockSeconds(this: void): number;

// Not supported

/** Not supported: prints a warning once and returns false with the command. */
declare function ExecuteCommand(
  this: void,
  command: string
): LuaMultiReturn<[isExecuted: false, command: string]>;

/** Not supported: prints a warning once and returns nil. */
declare function LoadResourceFile(this: void, resourceName: string, fileName: string): undefined;

// Voice. AmericasM handles proximity and channels by itself, so many functions have no effect.

/** Always true. */
declare function MumbleIsConnected(this: void): boolean;

/** Does nothing. */
declare function MumbleSetServerAddress(this: void, address: string, port: number): void;

/** Does nothing. */
declare function MumbleSetAudioInputIntent(this: void, intent: number | string): void;

/** Does nothing. */
declare function MumbleSetAudioOutputIntent(this: void, intent: number | string): void;

/** Sets the voice range to the nearest of whisper, normal and shout, in metres. */
declare function MumbleSetTalkerProximity(this: void, distance: number): void;

/** The distance of `MumbleSetTalkerProximity`, 12 by default. */
declare function MumbleGetTalkerProximity(this: void): number;

/** The same as `MumbleSetTalkerProximity`. */
declare const MumbleSetAudioInputDistance: typeof MumbleSetTalkerProximity;

/** Does nothing. */
declare function MumbleSetAudioOutputDistance(this: void, distance: number): void;

/** Stores the channel for `MumbleGetVoiceChannelFromServerId`. */
declare function MumbleSetVoiceChannel(this: void, channel: number): void;

/** The channel of the local player, the id of another known player, or -1. */
declare function MumbleGetVoiceChannelFromServerId(this: void, serverId: number): number;

/** Does nothing. */
declare function MumbleAddVoiceChannelListen(this: void, channel: number): void;

/** Does nothing. */
declare function MumbleRemoveVoiceChannelListen(this: void, channel: number): void;

/** Does nothing. */
declare function MumbleAddVoiceTargetChannel(this: void, target: number, channel: number): void;

/** Does nothing. */
declare function MumbleRemoveVoiceTargetChannel(this: void, target: number, channel: number): void;

/** Does nothing. */
declare function MumbleClearVoiceTargetChannels(this: void, target: number): void;

/** Chooses the voice target: its players hear the local player at any distance. */
declare function MumbleSetVoiceTarget(this: void, target: number): void;

/** The chosen voice target, 0 by default. */
declare function MumbleGetVoiceTarget(this: void): number;

/** Removes every player from a voice target. */
declare function MumbleClearVoiceTargetPlayers(this: void, target: number): void;

/** The same as `MumbleClearVoiceTargetPlayers`. */
declare const MumbleClearVoiceTarget: typeof MumbleClearVoiceTargetPlayers;

/** Adds a player to a voice target. */
declare function MumbleAddVoiceTargetPlayerByServerId(
  this: void,
  target: number,
  serverId: number
): void;

/** The same as `MumbleAddVoiceTargetPlayerByServerId`. */
declare const MumbleAddVoiceTargetPlayer: typeof MumbleAddVoiceTargetPlayerByServerId;

/** Removes a player from a voice target. */
declare function MumbleRemoveVoiceTargetPlayerByServerId(
  this: void,
  target: number,
  serverId: number
): void;

/** The same as `MumbleRemoveVoiceTargetPlayerByServerId`. */
declare const MumbleRemoveVoiceTargetPlayer: typeof MumbleRemoveVoiceTargetPlayerByServerId;

/** 1 while a player talks, otherwise false. */
declare function MumbleIsPlayerTalking(this: void, player: number): 1 | false;

/** Whether a player talks. */
declare function NetworkIsPlayerTalking(this: void, player: number): boolean;

/** Plays a player's voice at a volume, at any distance. A negative volume ends it. */
declare function MumbleSetVolumeOverrideByServerId(
  this: void,
  serverId: number,
  volume: number
): void;

/** The same as `MumbleSetVolumeOverrideByServerId`. */
declare const MumbleSetVolumeOverride: typeof MumbleSetVolumeOverrideByServerId;

/** Plays a player's voice through a submix, or through none with -1. Needs a volume override. */
declare function MumbleSetSubmixForServerId(this: void, serverId: number, submixId: number): void;

/** Creates a submix and returns its id. */
declare function CreateAudioSubmix(this: void, name: string): number;

/** Gives a submix the radio effect. */
declare function SetAudioSubmixEffectRadioFx(this: void, submixId: number, slot: number): void;

/** Does nothing. */
declare function SetAudioSubmixEffectParamInt(this: void, submixId: number, ...args: any[]): void;

/** Does nothing. */
declare function SetAudioSubmixEffectParamFloat(this: void, submixId: number, ...args: any[]): void;

/** Does nothing. */
declare function SetAudioSubmixOutputVolumes(this: void, submixId: number, ...args: any[]): void;

/** Does nothing. */
declare function AddAudioSubmixOutput(this: void, submixId: number, outputId: number): void;
