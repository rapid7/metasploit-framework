# -*- coding: binary -*-

#
# This mixin is a simplistic implementation of X11 xkeyboard protocol
#
# Wireshark dissector: https://wiki.wireshark.org/X11
#

# Mixin implementing X11 XKEYBOARD protocol structs and Linux keycode lookups
module Rex::Proto::X11::Xkeyboard
  # Generated via `awk '/^#define KEY_/ && $3 ~ /^[0-9]+$/ && ($3 + 8) <= 255 { printf "    \x27%s\x27 => 0x%02x,\n", $2, $3+8 }' /usr/include/linux/input-event-codes.h`
  SPECIAL_KEYS = {
    # Punctuation & symbols
    '-' => 'KEY_MINUS',
    '_' => 'KEY_MINUS',
    '=' => 'KEY_EQUAL',
    '+' => 'KEY_EQUAL',
    ' ' => 'KEY_SPACE',
    "\n" => 'KEY_ENTER',
    "\t" => 'KEY_TAB',
    '[' => 'KEY_LEFTBRACE',
    '{' => 'KEY_LEFTBRACE',
    ']' => 'KEY_RIGHTBRACE',
    '}' => 'KEY_RIGHTBRACE',
    ';' => 'KEY_SEMICOLON',
    ':' => 'KEY_SEMICOLON',
    "'" => 'KEY_APOSTROPHE',
    '"' => 'KEY_APOSTROPHE',
    '`' => 'KEY_GRAVE',
    '~' => 'KEY_GRAVE',
    '\\' => 'KEY_BACKSLASH',
    '|' => 'KEY_BACKSLASH',
    ',' => 'KEY_COMMA',
    '<' => 'KEY_COMMA',
    '.' => 'KEY_DOT',
    '>' => 'KEY_DOT',
    '/' => 'KEY_SLASH',
    '?' => 'KEY_SLASH',

    # Shifted digits
    '!' => 'KEY_1',
    '@' => 'KEY_2',
    '#' => 'KEY_3',
    '$' => 'KEY_4',
    '%' => 'KEY_5',
    '^' => 'KEY_6',
    '&' => 'KEY_7',
    '*' => 'KEY_8',
    '(' => 'KEY_9',
    ')' => 'KEY_0',

    # Common short aliases
    'lshift' => 'KEY_LEFTSHIFT',
    'rshift' => 'KEY_RIGHTSHIFT',
    'shift' => 'KEY_LEFTSHIFT',
    'lctrl' => 'KEY_LEFTCTRL',
    'rctrl' => 'KEY_RIGHTCTRL',
    'ctrl' => 'KEY_LEFTCTRL',
    'lalt' => 'KEY_LEFTALT',
    'ralt' => 'KEY_RIGHTALT',
    'alt' => 'KEY_LEFTALT',
    'meta' => 'KEY_LEFTMETA',
    'super' => 'KEY_LEFTMETA',
    'del' => 'KEY_DELETE',
    'ins' => 'KEY_INSERT',
    'pgup' => 'KEY_PAGEUP',
    'pgdn' => 'KEY_PAGEDOWN',
    'prtsc' => 'KEY_SYSRQ'
  }.freeze

  KEYCODES = {
    'KEY_RESERVED' => 0x08,
    'KEY_ESC' => 0x09,
    'KEY_1' => 0x0a,
    'KEY_2' => 0x0b,
    'KEY_3' => 0x0c,
    'KEY_4' => 0x0d,
    'KEY_5' => 0x0e,
    'KEY_6' => 0x0f,
    'KEY_7' => 0x10,
    'KEY_8' => 0x11,
    'KEY_9' => 0x12,
    'KEY_0' => 0x13,
    'KEY_MINUS' => 0x14,
    'KEY_EQUAL' => 0x15,
    'KEY_BACKSPACE' => 0x16,
    'KEY_TAB' => 0x17,
    'KEY_Q' => 0x18,
    'KEY_W' => 0x19,
    'KEY_E' => 0x1a,
    'KEY_R' => 0x1b,
    'KEY_T' => 0x1c,
    'KEY_Y' => 0x1d,
    'KEY_U' => 0x1e,
    'KEY_I' => 0x1f,
    'KEY_O' => 0x20,
    'KEY_P' => 0x21,
    'KEY_LEFTBRACE' => 0x22,
    'KEY_RIGHTBRACE' => 0x23,
    'KEY_ENTER' => 0x24,
    'KEY_LEFTCTRL' => 0x25,
    'KEY_A' => 0x26,
    'KEY_S' => 0x27,
    'KEY_D' => 0x28,
    'KEY_F' => 0x29,
    'KEY_G' => 0x2a,
    'KEY_H' => 0x2b,
    'KEY_J' => 0x2c,
    'KEY_K' => 0x2d,
    'KEY_L' => 0x2e,
    'KEY_SEMICOLON' => 0x2f,
    'KEY_APOSTROPHE' => 0x30,
    'KEY_GRAVE' => 0x31,
    'KEY_LEFTSHIFT' => 0x32,
    'KEY_BACKSLASH' => 0x33,
    'KEY_Z' => 0x34,
    'KEY_X' => 0x35,
    'KEY_C' => 0x36,
    'KEY_V' => 0x37,
    'KEY_B' => 0x38,
    'KEY_N' => 0x39,
    'KEY_M' => 0x3a,
    'KEY_COMMA' => 0x3b,
    'KEY_DOT' => 0x3c,
    'KEY_SLASH' => 0x3d,
    'KEY_RIGHTSHIFT' => 0x3e,
    'KEY_KPASTERISK' => 0x3f,
    'KEY_LEFTALT' => 0x40,
    'KEY_SPACE' => 0x41,
    'KEY_CAPSLOCK' => 0x42,
    'KEY_F1' => 0x43,
    'KEY_F2' => 0x44,
    'KEY_F3' => 0x45,
    'KEY_F4' => 0x46,
    'KEY_F5' => 0x47,
    'KEY_F6' => 0x48,
    'KEY_F7' => 0x49,
    'KEY_F8' => 0x4a,
    'KEY_F9' => 0x4b,
    'KEY_F10' => 0x4c,
    'KEY_NUMLOCK' => 0x4d,
    'KEY_SCROLLLOCK' => 0x4e,
    'KEY_KP7' => 0x4f,
    'KEY_KP8' => 0x50,
    'KEY_KP9' => 0x51,
    'KEY_KPMINUS' => 0x52,
    'KEY_KP4' => 0x53,
    'KEY_KP5' => 0x54,
    'KEY_KP6' => 0x55,
    'KEY_KPPLUS' => 0x56,
    'KEY_KP1' => 0x57,
    'KEY_KP2' => 0x58,
    'KEY_KP3' => 0x59,
    'KEY_KP0' => 0x5a,
    'KEY_KPDOT' => 0x5b,
    'KEY_ZENKAKUHANKAKU' => 0x5d,
    'KEY_102ND' => 0x5e,
    'KEY_F11' => 0x5f,
    'KEY_F12' => 0x60,
    'KEY_RO' => 0x61,
    'KEY_KATAKANA' => 0x62,
    'KEY_HIRAGANA' => 0x63,
    'KEY_HENKAN' => 0x64,
    'KEY_KATAKANAHIRAGANA' => 0x65,
    'KEY_MUHENKAN' => 0x66,
    'KEY_KPJPCOMMA' => 0x67,
    'KEY_KPENTER' => 0x68,
    'KEY_RIGHTCTRL' => 0x69,
    'KEY_KPSLASH' => 0x6a,
    'KEY_SYSRQ' => 0x6b,
    'KEY_RIGHTALT' => 0x6c,
    'KEY_LINEFEED' => 0x6d,
    'KEY_HOME' => 0x6e,
    'KEY_UP' => 0x6f,
    'KEY_PAGEUP' => 0x70,
    'KEY_LEFT' => 0x71,
    'KEY_RIGHT' => 0x72,
    'KEY_END' => 0x73,
    'KEY_DOWN' => 0x74,
    'KEY_PAGEDOWN' => 0x75,
    'KEY_INSERT' => 0x76,
    'KEY_DELETE' => 0x77,
    'KEY_MACRO' => 0x78,
    'KEY_MUTE' => 0x79,
    'KEY_VOLUMEDOWN' => 0x7a,
    'KEY_VOLUMEUP' => 0x7b,
    'KEY_POWER' => 0x7c,
    'KEY_KPEQUAL' => 0x7d,
    'KEY_KPPLUSMINUS' => 0x7e,
    'KEY_PAUSE' => 0x7f,
    'KEY_SCALE' => 0x80,
    'KEY_KPCOMMA' => 0x81,
    'KEY_HANGEUL' => 0x82,
    'KEY_HANJA' => 0x83,
    'KEY_YEN' => 0x84,
    'KEY_LEFTMETA' => 0x85,
    'KEY_RIGHTMETA' => 0x86,
    'KEY_COMPOSE' => 0x87,
    'KEY_STOP' => 0x88,
    'KEY_AGAIN' => 0x89,
    'KEY_PROPS' => 0x8a,
    'KEY_UNDO' => 0x8b,
    'KEY_FRONT' => 0x8c,
    'KEY_COPY' => 0x8d,
    'KEY_OPEN' => 0x8e,
    'KEY_PASTE' => 0x8f,
    'KEY_FIND' => 0x90,
    'KEY_CUT' => 0x91,
    'KEY_HELP' => 0x92,
    'KEY_MENU' => 0x93,
    'KEY_CALC' => 0x94,
    'KEY_SETUP' => 0x95,
    'KEY_SLEEP' => 0x96,
    'KEY_WAKEUP' => 0x97,
    'KEY_FILE' => 0x98,
    'KEY_SENDFILE' => 0x99,
    'KEY_DELETEFILE' => 0x9a,
    'KEY_XFER' => 0x9b,
    'KEY_PROG1' => 0x9c,
    'KEY_PROG2' => 0x9d,
    'KEY_WWW' => 0x9e,
    'KEY_MSDOS' => 0x9f,
    'KEY_COFFEE' => 0xa0,
    'KEY_ROTATE_DISPLAY' => 0xa1,
    'KEY_CYCLEWINDOWS' => 0xa2,
    'KEY_MAIL' => 0xa3,
    'KEY_BOOKMARKS' => 0xa4,
    'KEY_COMPUTER' => 0xa5,
    'KEY_BACK' => 0xa6,
    'KEY_FORWARD' => 0xa7,
    'KEY_CLOSECD' => 0xa8,
    'KEY_EJECTCD' => 0xa9,
    'KEY_EJECTCLOSECD' => 0xaa,
    'KEY_NEXTSONG' => 0xab,
    'KEY_PLAYPAUSE' => 0xac,
    'KEY_PREVIOUSSONG' => 0xad,
    'KEY_STOPCD' => 0xae,
    'KEY_RECORD' => 0xaf,
    'KEY_REWIND' => 0xb0,
    'KEY_PHONE' => 0xb1,
    'KEY_ISO' => 0xb2,
    'KEY_CONFIG' => 0xb3,
    'KEY_HOMEPAGE' => 0xb4,
    'KEY_REFRESH' => 0xb5,
    'KEY_EXIT' => 0xb6,
    'KEY_MOVE' => 0xb7,
    'KEY_EDIT' => 0xb8,
    'KEY_SCROLLUP' => 0xb9,
    'KEY_SCROLLDOWN' => 0xba,
    'KEY_KPLEFTPAREN' => 0xbb,
    'KEY_KPRIGHTPAREN' => 0xbc,
    'KEY_NEW' => 0xbd,
    'KEY_REDO' => 0xbe,
    'KEY_F13' => 0xbf,
    'KEY_F14' => 0xc0,
    'KEY_F15' => 0xc1,
    'KEY_F16' => 0xc2,
    'KEY_F17' => 0xc3,
    'KEY_F18' => 0xc4,
    'KEY_F19' => 0xc5,
    'KEY_F20' => 0xc6,
    'KEY_F21' => 0xc7,
    'KEY_F22' => 0xc8,
    'KEY_F23' => 0xc9,
    'KEY_F24' => 0xca,
    'KEY_PLAYCD' => 0xd0,
    'KEY_PAUSECD' => 0xd1,
    'KEY_PROG3' => 0xd2,
    'KEY_PROG4' => 0xd3,
    'KEY_ALL_APPLICATIONS' => 0xd4,
    'KEY_SUSPEND' => 0xd5,
    'KEY_CLOSE' => 0xd6,
    'KEY_PLAY' => 0xd7,
    'KEY_FASTFORWARD' => 0xd8,
    'KEY_BASSBOOST' => 0xd9,
    'KEY_PRINT' => 0xda,
    'KEY_HP' => 0xdb,
    'KEY_CAMERA' => 0xdc,
    'KEY_SOUND' => 0xdd,
    'KEY_QUESTION' => 0xde,
    'KEY_EMAIL' => 0xdf,
    'KEY_CHAT' => 0xe0,
    'KEY_SEARCH' => 0xe1,
    'KEY_CONNECT' => 0xe2,
    'KEY_FINANCE' => 0xe3,
    'KEY_SPORT' => 0xe4,
    'KEY_SHOP' => 0xe5,
    'KEY_ALTERASE' => 0xe6,
    'KEY_CANCEL' => 0xe7,
    'KEY_BRIGHTNESSDOWN' => 0xe8,
    'KEY_BRIGHTNESSUP' => 0xe9,
    'KEY_MEDIA' => 0xea,
    'KEY_SWITCHVIDEOMODE' => 0xeb,
    'KEY_KBDILLUMTOGGLE' => 0xec,
    'KEY_KBDILLUMDOWN' => 0xed,
    'KEY_KBDILLUMUP' => 0xee,
    'KEY_SEND' => 0xef,
    'KEY_REPLY' => 0xf0,
    'KEY_FORWARDMAIL' => 0xf1,
    'KEY_SAVE' => 0xf2,
    'KEY_DOCUMENTS' => 0xf3,
    'KEY_BATTERY' => 0xf4,
    'KEY_BLUETOOTH' => 0xf5,
    'KEY_WLAN' => 0xf6,
    'KEY_UWB' => 0xf7,
    'KEY_UNKNOWN' => 0xf8,
    'KEY_VIDEO_NEXT' => 0xf9,
    'KEY_VIDEO_PREV' => 0xfa,
    'KEY_BRIGHTNESS_CYCLE' => 0xfb,
    'KEY_BRIGHTNESS_AUTO' => 0xfc,
    'KEY_DISPLAY_OFF' => 0xfd,
    'KEY_WWAN' => 0xfe,
    'KEY_RFKILL' => 0xff
  }.freeze

  KB_SHIFT_KEYS = '!@#$%^&*()_+{}|:"<>?~'.chars.freeze

  # Resolve a key character, alias, or Linux KEY_* name to its canonical key name.
  #
  # @param input [String, Symbol, nil] Character, alias, or KEY_* identifier
  # @return [String, nil] Canonical KEY_* constant name, or nil if unknown
  def self.key_name_for(input)
    return nil if input.nil?

    str = input.to_s
    return SPECIAL_KEYS[str] if SPECIAL_KEYS.key?(str)
    return SPECIAL_KEYS[str.downcase] if SPECIAL_KEYS.key?(str.downcase)

    normalized = str.upcase
    return normalized if KEYCODES.key?(normalized)

    candidate = "KEY_#{normalized}"
    return candidate if KEYCODES.key?(candidate)

    nil
  end

  # Resolve a key character, alias, or Linux KEY_* name to its X11 keycode.
  #
  # @param input [String, Symbol, nil] Character, alias, or KEY_* identifier
  # @return [Integer, nil] 8-bit X11 keycode, or nil if unknown
  def self.keycode_for(input)
    name = key_name_for(input)
    KEYCODES[name] if name
  end

  # Resolve a key character, alias, or Linux KEY_* name to its canonical key name.
  #
  # @param input [String, Symbol, nil] Character, alias, or KEY_* identifier
  # @return [String, nil] Canonical KEY_* constant name, or nil if unknown
  def key_name_for(input)
    Rex::Proto::X11::Xkeyboard.key_name_for(input)
  end

  # Resolve a key character, alias, or Linux KEY_* name to its X11 keycode.
  #
  # @param input [String, Symbol, nil] Character, alias, or KEY_* identifier
  # @return [Integer, nil] 8-bit X11 keycode, or nil if unknown
  def keycode_for(input)
    Rex::Proto::X11::Xkeyboard.keycode_for(input)
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__latch__lock__state__request__t.html
  class X11LatchLockStateRequest < BinData::Record
    endian :little
    uint8 :xkeyboard_id # opcode
    uint8 :extension_minor, value: 5 # LatchLockState
    uint16 :request_length, value: -> { num_bytes / 4 }
    uint16 :device_spec, initial_value: 256
    uint8 :affect_mod_locks, initial_value: 0
    uint8 :mod_locks, initial_value: 0
    uint8 :lock_group, initial_value: 1
    uint8 :group_lock, initial_value: 0
    uint8 :affect_mod_latches, initial_value: 0
    uint8 :pad0, initial_value: 0
    uint8 :latch_group, initial_value: 0
    uint16 :group_latch, initial_value: 0
    uint8 :pad1, initial_value: 0
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__key__mod__map__t.html
  class X11KeyModMap < BinData::Record
    endian :little
    uint8 :keycode
    uint8 :mods # bit array, shift, lock, control, 1, 2, 3, 4, 5
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__key__sym__map__iterator__t.html
  class X11Sym < BinData::Uint32le
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__key__sym__map__t.html
  class X11KeySymEntry < BinData::Record
    endian :little
    uint32 :kt_index
    uint8 :group_info
    uint8 :width
    uint16 :n_syms
    # next we have a list of syms, length is n_syms
    array :key_sym_array,
          type: :X11Sym,
          initial_length: :n_syms
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__mod__def__t.html
  class X11ModDef < BinData::Record
    endian :little
    uint8 :mask
    uint8 :real_mods
    uint16 :vmods
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__kt__map__entry__t.html
  class X11KeyMapEntry < BinData::Record
    endian :little
    uint8 :active
    uint8 :mods_mask # bit array, shift, lock, control, 1, 2, 3, 4, 5
    uint8 :level
    uint8 :mods_mods # bit array, shift, lock, control, 1, 2, 3, 4, 5
    uint16 :mods_vmods # bit array, 0-15
    uint16 :pad
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__key__type__t.html
  class X11KeyType < BinData::Record
    endian :little
    uint8 :mods_mask
    uint8 :mods_mods
    uint16 :mods_vmods
    uint8 :num_levels
    uint8 :n_map_entries
    uint8 :has_preserve # 8bit boolean, \x01 == true \x00 == false
    uint8 :pad
    # next we have a list of KEYMAPENTRY, length is :n_map_entries
    array :key_map_array,
          type: :X11KeyMapEntry,
          initial_length: :n_map_entries
    # not sure how to tell how many of these there are
    array :key_mods_array,
          type: :X11ModDef,
          initial_length: :n_map_entries,
          onlyif: -> { has_preserve == 1 }
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__get__map__request__t.html
  class X11GetMapRequest < BinData::Record
    endian :little
    uint8 :xkeyboard_id # opcode
    uint8 :extension_minor, value: 8 # GetMap
    uint16 :request_length, value: -> { num_bytes / 4 }
    uint16 :device_spec, value: 256 # XXX does this come from elsewhere?
    # full mappings from wireshark, uint16 total size
    # .... .... .... ...0 = KeyTypes: False
    # .... .... .... ..0. = KeySyms: False
    # .... .... .... .0.. = ModifierMap: False
    # .... .... .... 0... = ExplicitComponents: False
    # .... .... ...0 .... = KeyActions: False
    # .... .... ..0. .... = KeyBehaviors: False
    # .... .... .0.. .... = VirtualMods: False
    # .... .... 0... .... = VirtualModMap: False
    bit1 :full_virtual_mod_map, initial_value: 0
    bit1 :full_virtual_mods, initial_value: 0
    bit1 :full_key_behaviors, initial_value: 0
    bit1 :full_key_actions, initial_value: 0
    bit1 :full_explicit_components, initial_value: 0
    bit1 :full_modifier_map, initial_value: 0
    bit1 :full_key_syms, initial_value: 0
    bit1 :full_key_types, initial_value: 0
    bit8 :full_null_pad, value: 0

    # partial mappings from wireshark, uint16 total size
    # .... .... .... ...0 = KeyTypes: False
    # .... .... .... ..0. = KeySyms: False
    # .... .... .... .0.. = ModifierMap: False
    # .... .... .... 0... = ExplicitComponents: False
    # .... .... ...0 .... = KeyActions: False
    # .... .... ..0. .... = KeyBehaviors: False
    # .... .... .0.. .... = VirtualMods: False
    # .... .... 0... .... = VirtualModMap: False
    bit1 :partial_virtual_mod_map, initial_value: 0
    bit1 :partial_virtual_mods, initial_value: 0
    bit1 :partial_key_behaviors, initial_value: 0
    bit1 :partial_key_actions, initial_value: 0
    bit1 :partial_explicit_components, initial_value: 0
    bit1 :partial_modifier_map, initial_value: 0
    bit1 :partial_key_syms, initial_value: 0
    bit1 :partial_key_types, initial_value: 0
    bit8 :partial_null_pad, value: 0

    uint8 :first_type
    uint8 :n_types
    uint8 :first_key_sym
    uint8 :n_key_syms
    uint8 :first_key_action
    uint8 :n_key_action
    uint8 :first_key_behavior
    uint8 :n_key_behavior
    bit1 :virtual_mod1, initial_value: 0
    bit1 :virtual_mod2, initial_value: 0
    bit1 :virtual_mod3, initial_value: 0
    bit1 :virtual_mod4, initial_value: 0
    bit1 :virtual_mod5, initial_value: 0
    bit1 :virtual_mod6, initial_value: 0
    bit1 :virtual_mod7, initial_value: 0
    bit1 :virtual_mod8, initial_value: 0
    bit1 :virtual_mod9, initial_value: 0
    bit1 :virtual_mod10, initial_value: 0
    bit1 :virtual_mod11, initial_value: 0
    bit1 :virtual_mod12, initial_value: 0
    bit1 :virtual_mod13, initial_value: 0
    bit1 :virtual_mod14, initial_value: 0
    bit1 :virtual_mod15, initial_value: 0
    bit1 :virtual_mod16, initial_value: 0
    uint8 :first_key_explicit
    uint8 :n_key_explicit
    uint8 :first_mod_map_key
    uint8 :n_mod_map_keys
    uint8 :first_vmod_map_key
    uint8 :n_vmod_map_keys
    uint16 :pad
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__get__map__reply__t.html
  class X11GetMapResponse < BinData::Record
    endian :little
    uint8 :reply
    uint8 :device_id
    uint16 :sequence_number # xkb-GetMap
    uint32 :response_length
    uint16 :pad0 # 2x uint8 pads, we just combine
    uint8 :min_key_code
    uint8 :max_key_code
    uint16 :presents # needs to be converted to bits...
    uint8 :first_type
    uint8 :n_types
    uint8 :total_types
    uint8 :first_key_sym
    uint16 :total_sym
    uint8 :n_key_sym
    uint8 :first_key_action
    uint16 :total_key_action
    uint8 :n_key_action
    uint8 :first_key_behavior
    uint8 :n_key_behavior # yes this order is not like the previous
    uint8 :total_key_behavior
    uint8 :first_key_explicit
    uint8 :n_key_explicit
    uint8 :total_key_explicit
    uint8 :first_mod_map_key
    uint8 :n_mod_map_key
    uint8 :total_mod_map_key
    uint8 :first_vmod_map_key
    uint8 :n_vmod_map_key
    uint8 :total_vmod_map_key
    uint8 :pad1
    uint16 :virtual_mods # bit array
    # next we have a list of KEYTYPE, length is :n_types
    array :key_types_array,
          type: :X11KeyType,
          initial_length: :n_types
    # next we have a list of X11KeySymEntry
    array :key_map_array,
          type: :X11KeySymEntry,
          initial_length: :n_key_sym
    # next we have a list of X11KeyModMap
    array :key_mod_map_array,
          type: :X11KeyModMap,
          initial_length: :total_mod_map_key
    rest :pad2
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__select__events__request__t.html
  class X11SelectEvents < BinData::Record
    endian :little
    uint8 :xkeyboard_id # opcode
    uint8 :extension_minor, value: 1 # SelectEvent
    uint16 :request_length, value: -> { num_bytes / 4 }
    uint16 :device_spec, value: 3
    # affect_which mappings from wireshark, uint16 total size
    # .... .... .... ...0 = NewKeyboardNotify: False
    # .... .... .... ..0. = MapNotify: False
    # .... .... .... .0.. = StateNotify: False
    # .... .... .... 0... = ControlsNotify: False
    # .... .... ...0 .... = IndicatorStateNotify: False
    # .... .... ..0. .... = IndicatorMapNotify: False
    # .... .... .0.. .... = NamesNotify: False
    # .... .... 0... .... = CompatMapNotify: False
    # .... ...0 .... .... = BellNotify: False
    # .... ..0. .... .... = ActionMessage: False
    # .... .0.. .... .... = AccessXNotify: False
    # .... 0... .... .... = ExtensionDeviceNotify: False
    bit1 :affect_which_compat_map_notify, initial_value: 0
    bit1 :affect_which_names_notify, initial_value: 0
    bit1 :affect_which_indicator_map_notify, initial_value: 0
    bit1 :affect_which_indicator_state_notify, initial_value: 0
    bit1 :affect_which_controls_notify, initial_value: 0
    bit1 :affect_which_state_notify, initial_value: 0
    bit1 :affect_which_map_notify, initial_value: 0
    bit1 :affect_which_new_keyboard_notify, initial_value: 0

    bit4 :affect_which_null_pad, value: 0
    bit1 :affect_which_extension_device_notify, initial_value: 0
    bit1 :affect_which_access_x_notify, initial_value: 0
    bit1 :affect_which_action_message, initial_value: 0
    bit1 :affect_which_bell_notify, initial_value: 0
    # clear mappings from wireshark, uint16 total size
    # .... .... .... ...0 = NewKeyboardNotify: False
    # .... .... .... ..0. = MapNotify: False
    # .... .... .... .0.. = StateNotify: False
    # .... .... .... 0... = ControlsNotify: False
    # .... .... ...0 .... = IndicatorStateNotify: False
    # .... .... ..0. .... = IndicatorMapNotify: False
    # .... .... .0.. .... = NamesNotify: False
    # .... .... 0... .... = CompatMapNotify: False
    # .... ...0 .... .... = BellNotify: False
    # .... ..0. .... .... = ActionMessage: False
    # .... .0.. .... .... = AccessXNotify: False
    # .... 0... .... .... = ExtensionDeviceNotify: False
    bit1 :clear_compat_map_notify, initial_value: 0
    bit1 :clear_names_notify, initial_value: 0
    bit1 :clear_indicator_map_notify, initial_value: 0
    bit1 :clear_indicator_state_notify, initial_value: 0
    bit1 :clear_controls_notify, initial_value: 0
    bit1 :clear_state_notify, initial_value: 0
    bit1 :clear_map_notify, initial_value: 0
    bit1 :clear_new_keyboard_notify, initial_value: 0

    bit4 :clear_null_pad, value: 0
    bit1 :clear_extension_device_notify, initial_value: 0
    bit1 :clear_access_x_notify, initial_value: 0
    bit1 :clear_action_message, initial_value: 0
    bit1 :clear_bell_notify, initial_value: 0
    # select_all mappings from wireshark, uint16 total size
    # .... .... .... ...0 = NewKeyboardNotify: False
    # .... .... .... ..0. = MapNotify: False
    # .... .... .... .0.. = StateNotify: False
    # .... .... .... 0... = ControlsNotify: False
    # .... .... ...0 .... = IndicatorStateNotify: False
    # .... .... ..0. .... = IndicatorMapNotify: False
    # .... .... .0.. .... = NamesNotify: False
    # .... .... 0... .... = CompatMapNotify: False
    # .... ...0 .... .... = BellNotify: False
    # .... ..0. .... .... = ActionMessage: False
    # .... .0.. .... .... = AccessXNotify: False
    # .... 0... .... .... = ExtensionDeviceNotify: False
    bit1 :select_all_compat_map_notify, initial_value: 0
    bit1 :select_all_names_notify, initial_value: 0
    bit1 :select_all_indicator_map_notify, initial_value: 0
    bit1 :select_all_indicator_state_notify, initial_value: 0
    bit1 :select_all_controls_notify, initial_value: 0
    bit1 :select_all_state_notify, initial_value: 0
    bit1 :select_all_map_notify, initial_value: 0
    bit1 :select_all_new_keyboard_notify, initial_value: 0

    bit4 :select_all_null_pad, value: 0
    bit1 :select_all_extension_device_notify, initial_value: 0
    bit1 :select_all_access_x_notify, initial_value: 0
    bit1 :select_all_action_message, initial_value: 0
    bit1 :select_all_bell_notify, initial_value: 0
    # affect_map mappings from wireshark, uint16 total size
    # .... .... .... ...0 = KeyTypes: False
    # .... .... .... ..0. = KeySyms: False
    # .... .... .... .0.. = ModifierMap: False
    # .... .... .... 0... = ExplicitComponents: False
    # .... .... ...0 .... = KeyActions: False
    # .... .... ..0. .... = KeyBehaviors: False
    # .... .... .0.. .... = VirtualMods: False
    # .... .... 0... .... = VirtualModMap: False
    bit1 :affect_map_virtual_mod_map, initial_value: 0
    bit1 :affect_map_virtual_mods, initial_value: 0
    bit1 :affect_map_key_behaviors, initial_value: 0
    bit1 :affect_map_key_actions, initial_value: 0
    bit1 :affect_map_explicit_components, initial_value: 0
    bit1 :affect_map_modifier_map, initial_value: 0
    bit1 :affect_map_key_syms, initial_value: 0
    bit1 :affect_map_key_types, initial_value: 0
    bit8 :affect_map_null_pad, value: 0
    # mapping mappings from wireshark, uint16 total size
    # .... .... .... ...0 = KeyTypes: False
    # .... .... .... ..0. = KeySyms: False
    # .... .... .... .0.. = ModifierMap: False
    # .... .... .... 0... = ExplicitComponents: False
    # .... .... ...0 .... = KeyActions: False
    # .... .... ..0. .... = KeyBehaviors: False
    # .... .... .0.. .... = VirtualMods: False
    # .... .... 0... .... = VirtualModMap: False
    bit1 :map_virtual_mod_map, initial_value: 0
    bit1 :map_virtual_mods, initial_value: 0
    bit1 :map_key_behaviors, initial_value: 0
    bit1 :map_key_actions, initial_value: 0
    bit1 :map_explicit_components, initial_value: 0
    bit1 :map_modifier_map, initial_value: 0
    bit1 :map_key_syms, initial_value: 0
    bit1 :map_key_types, initial_value: 0
    bit8 :map_null_pad, value: 0
    # affect_new_keyboard mappings from wireshark, uint16 total size
    # .... .... .... ...0 = Keycodes: False
    # .... .... .... ..0. = Geometry: False
    # .... .... .... .0.. = DeviceID: False
    bit5 :affect_new_keyboard_null_pad, value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
    bit1 :affect_new_keyboard_device_id, initial_value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
    bit1 :affect_new_keyboard_geometry, initial_value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
    bit1 :affect_new_keyboard_key_codes, initial_value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
    bit8 :affect_new_keyboard_null_pad2, value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
    # new_keyboard_details mappings from wireshark, uint16 total size
    # .... .... .... ...0 = Keycodes: False
    # .... .... .... ..0. = Geometry: False
    # .... .... .... .0.. = DeviceID: False
    bit5 :new_keyboard_details_null_pad, value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
    bit1 :new_keyboard_details_device_id, initial_value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
    bit1 :new_keyboard_details_geometry, initial_value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
    bit1 :new_keyboard_details_key_codes, initial_value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
    bit8 :new_keyboard_details_null_pad2, value: 0, onlyif: -> { affect_which_new_keyboard_notify == 1 } # may be others but thats all thats observed and implemented at this point
  end

  # https://xcb.freedesktop.org/manual/structxcb__query__keymap__request__t.html
  class X11QueryKeyMapRequest < BinData::Record
    endian :little
    uint8 :opcode, value: 44 # QueryKeymap
    uint8 :pad
    uint16 :request_length, value: -> { num_bytes / 4 }
  end

  # https://xcb.freedesktop.org/manual/structxcb__query__keymap__reply__t.html
  class X11QueryKeyMapResponse < BinData::Record
    endian :little
    uint8 :reply
    uint8 :pad
    uint16 :sequence_number
    uint32 :response_length
    # byte sequence
    uint8_array :data, initial_length: 32
  end

  # https://xcb.freedesktop.org/manual/structxcb__xkb__bell__request__t.html
  class X11BellRequest < BinData::Record
    endian :little
    uint8 :xkeyboard_id # opcode
    uint8 :extension_minor, value: 3 # Bell
    uint16 :request_length, value: -> { num_bytes / 4 }
    uint16 :device_spec, value: 256 # XXX does this come from elsewhere?
    uint16 :bell_class, value: 768
    uint16 :bell_id, value: 1024
    uint8 :percent, initial_value: 50 # xxx do we want to change this?
    uint8 :force_sound, initial_value: 0 # 0 = false, 1 true?
    uint8 :sound_only, initial_value: 0 # 0 = false, 1 true?
    uint8 :pad0
    uint16 :pitch, initial_value: 0
    uint16 :duration, initial_value: 0
    uint16 :pad1
    uint32 :name, initial_value: 814 # XXX do we see this elsewhere?
    uint32 :window
  end
end
