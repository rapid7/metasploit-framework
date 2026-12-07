# -*- coding: binary -*-
require 'spec_helper'

RSpec.describe Rex::Proto::Steam do
  subject(:steam) do
    mod = Module.new
    mod.extend described_class
    mod
  end

  describe '#encode_message' do
    it 'properly encodes messages' do
      message = steam.encode_message('T', 'Test')
      expect(message).to eq("\xFF\xFF\xFF\xFF\x54Test")
    end
  end

  describe '#decode_message' do
    it 'does not decode overly short messages' do
      expect(steam.decode_message('foo')).to eq(nil)
    end

    it 'does not decode unknown messages' do
      expect(steam.decode_message("\xFF\xFF\xFF\x01blahblahblah")).to eq(nil)
    end

    it 'properly decodes valid messages' do
      type, message = steam.decode_message("\xFF\xFF\xFF\xFF\x54Test")
      expect(type).to eq(0x54)
      expect(message).to eq('Test')
    end
  end

  describe '#a2s_info_decode' do
    it 'extracts a2s_info fields properly' do
      expected_info = {
        version: 17, name: "-=THE BATTLEGROUNDS *HARDCORE*=-", map: "aoc_battleground",
        folder: "ageofchivalry", game_name: "Age of Chivalry", game_id: 17510,
        players: "22/32", bots: 0, game_version: "1.0.0.6", type: "Dedicated",
        environment: "Linux", visibility: "public", VAC: "secured"
      }
      actual_info = steam.a2s_info_decode(File.binread(File.join(File.dirname(__FILE__), 'steam_info.bin')))
      expect(actual_info).to eq(expected_info)
    end

    # Regression: the environment byte 'm' (0x6d) also denotes Mac (alongside
    # the legacy 'o'), but its case branch was empty and yielded a nil
    # environment instead of 'Mac'.
    it "decodes the 'm' environment byte as Mac" do
      body = [
        17, 'Test Server', 'de_dust', 'cstrike', 'Counter-Strike',
        10, 5, 16, 0, 100, 109, 0, 0, '1.0.0.0', 0
      ].pack('CZ*Z*Z*Z*SCCCCCCCZ*C')
      response = steam.encode_message('I', body)

      expect(steam.a2s_info_decode(response)[:environment]).to eq('Mac')
    end
  end
end
