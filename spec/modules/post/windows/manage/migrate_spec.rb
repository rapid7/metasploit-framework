# -*- coding: binary -*-

require 'spec_helper'

RSpec.describe 'post/windows/manage/migrate' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    instance = load_and_create_module(
      module_type: 'post',
      reference_name: 'windows/manage/migrate'
    )
    instance.datastore['PPID'] = 0
    instance.datastore['PPID_NAME'] = nil
    instance
  end

  let(:sys_config) { double('SysConfig', getenv: 'C:\\Windows') }
  let(:proc_result) { double('Process', pid: 4242) }
  let(:sys_process) { double('SysProcess') }
  let(:sys) { double('Sys', config: sys_config, process: sys_process) }
  let(:session) { double('Session', arch: client_arch, sys: sys) }

  before do
    allow(mod).to receive(:session).and_return(session)
    allow(mod).to receive(:client).and_return(session)
    allow(mod).to receive(:sysinfo).and_return(target_sysinfo)
    allow(mod).to receive(:has_pid?).and_return(false)
    allow(mod).to receive(:print_status)
    allow(mod).to receive(:print_error)
    allow(sys_process).to receive(:[]).with(nil).and_return(nil)
    allow(sys_process).to receive(:execute).and_return(proc_result)
  end

  describe '#create_temp_proc' do
    context 'when an x86 session runs on an x64 target (WoW64)' do
      let(:client_arch) { ARCH_X86 }
      let(:target_sysinfo) { { 'Architecture' => ARCH_X64 } }

      it 'spawns Sysnative\\notepad.exe for native x64 migration' do
        expect(mod.create_temp_proc).to eq(4242)
        expect(sys_process).to have_received(:execute).with(
          'C:\\Windows\\Sysnative\\notepad.exe',
          nil,
          { 'Hidden' => true, 'ParentPid' => 0 }
        )
      end
    end

    context 'when an x64 session runs on an x64 target' do
      let(:client_arch) { ARCH_X64 }
      let(:target_sysinfo) { { 'Architecture' => ARCH_X64 } }

      it 'spawns System32\\notepad.exe' do
        expect(mod.create_temp_proc).to eq(4242)
        expect(sys_process).to have_received(:execute).with(
          'C:\\Windows\\System32\\notepad.exe',
          nil,
          { 'Hidden' => true, 'ParentPid' => 0 }
        )
      end
    end

    context 'when an x86 session runs on an x86 target' do
      let(:client_arch) { ARCH_X86 }
      let(:target_sysinfo) { { 'Architecture' => ARCH_X86 } }

      it 'spawns System32\\notepad.exe' do
        expect(mod.create_temp_proc).to eq(4242)
        expect(sys_process).to have_received(:execute).with(
          'C:\\Windows\\System32\\notepad.exe',
          nil,
          { 'Hidden' => true, 'ParentPid' => 0 }
        )
      end
    end

    context 'when sysinfo is nil' do
      let(:client_arch) { ARCH_X86 }
      let(:target_sysinfo) { nil }

      it 'falls back to client.arch' do
        expect(mod.create_temp_proc).to eq(4242)
        expect(sys_process).to have_received(:execute).with(
          'C:\\Windows\\System32\\notepad.exe',
          nil,
          { 'Hidden' => true, 'ParentPid' => 0 }
        )
      end
    end
  end
end
