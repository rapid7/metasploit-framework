require 'spec_helper'

RSpec.describe Msf::Payload::Linux::Migrate do
  [
    ['x86', "\x89\xc6"], ['x64', "\x49\x89\xfc"],
    ['armle', "\x00\x80\xa0\xe1"], ['aarch64', "\xf3\x03\x00\xaa"],
    ['mipsle', "\x25\x80\x80\x00"], ['mipsbe', "\x00\x80\x80\x25"],
    ['mips64', "\x00\x80\x80\x25"]
  ].each do |architecture, entry_instruction|
    context "for #{architecture}" do
      subject(:bootstrap) { loader.generate }

      let(:loader) do
        Class.new(Msf::Payload) do
          include Msf::Payload::Linux::Migrate
        end.new('Platform' => 'linux', 'Arch' => architecture)
      end

      it 'loads the bootstrap for the target instruction set' do
        expect(bootstrap).to start_with(entry_instruction.b)
      end
    end
  end
end
