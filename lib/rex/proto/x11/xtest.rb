# -*- coding: binary -*-
# frozen_string_literal: true

#
# This mixin is a simplistic implementation of X11 XTEST protocol
#
# Wireshark dissector: https://wiki.wireshark.org/X11
#

module Rex::Proto::X11::Xtest
  # https://xcb.freedesktop.org/manual/structxcb__test__fake__input__request__t.html
  class X11FakeInputRequest < BinData::Record
    KEY_PRESS = 2
    KEY_RELEASE = 3

    endian :little
    uint8 :xtest_id # opcode
    uint8 :extension_minor, value: 2 # FakeInput
    uint16 :request_length, value: -> { num_bytes / 4 }
    uint8 :event_type, initial_value: KEY_PRESS # 2 = KeyPress, 3 = KeyRelease
    uint8 :detail # keycode
    uint16 :pad0, initial_value: 0
    uint32 :time_ms, initial_value: 0
    uint32 :root, initial_value: 0
    string :pad1, length: 8
    int16 :root_x, initial_value: 0
    int16 :root_y, initial_value: 0
    string :pad2, length: 7
    uint8 :device_id, initial_value: 0
  end
end
