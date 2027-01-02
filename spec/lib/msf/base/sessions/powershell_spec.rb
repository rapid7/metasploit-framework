RSpec.describe Msf::Sessions::PowerShell do
  describe 'to_cmd processing' do
    it 'should not do anything for simple args' do
      expect(described_class.to_cmd([".\\test.exe"] + ['abc', '123'])).to eq(".\\test.exe abc 123")
      expect(described_class.to_cmd(["C:\\SysinternalsSuite\\procexp.exe"] + [])).to eq("C:\\SysinternalsSuite\\procexp.exe")
    end

    it 'should double single-quotes' do
      expect(described_class.to_cmd([".\\test.exe"] + ["'abc'"])).to eq(".\\test.exe '''abc'''")
    end

    it 'should escape less than' do
      expect(described_class.to_cmd([".\\test.exe"] + ["'abc'", '>', 'out.txt'])).to eq(".\\test.exe '''abc''' '>' out.txt")
    end

    it 'should escape other special chars' do
      expect(described_class.to_cmd([".\\test.exe"] + ["'abc'", '<', '(', ')', '$test', '`words`', 'abc,def'])).to eq(".\\test.exe '''abc''' '<' '(' ')' '$test' '`words`' 'abc,def'")
    end

    it 'should backslash escape double-quotes' do
      expect(described_class.to_cmd([".\\test.exe"] + ['"abc'])).to eq(".\\test.exe '\\\"abc'")
    end

    it 'should correctly backslash escape backslashes and double-quotes' do
      expect(described_class.to_cmd([".\\test.exe"] + ['\\"abc'])).to eq(".\\test.exe '\\\\\\\"abc'")
      expect(described_class.to_cmd([".\\test.exe"] + ['\\\\"abc'])).to eq(".\\test.exe '\\\\\\\\\\\"abc'")
      expect(described_class.to_cmd([".\\test.exe"] + ['\\\\"ab\\\\c'])).to eq(".\\test.exe '\\\\\\\\\\\"ab\\\\c'")
    end

    it 'should quote the executable and add the call operator' do
      expect(described_class.to_cmd([".\\test$.exe"] + ['abc'])).to eq("& '.\\test$.exe' abc")
      expect(described_class.to_cmd([".\\test'.exe"] + ['abc'])).to eq("& '.\\test''.exe' abc")
      expect(described_class.to_cmd(["C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"] + [])).to eq("& 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE'")
    end

    it 'should not expand environment variables' do
      expect(described_class.to_cmd([".\\test.exe"] + ['$env:path'])).to eq(".\\test.exe '$env:path'")
    end

    it 'should not respect PowerShell Magic' do
      expect(described_class.to_cmd([".\\test.exe"] + ['--%', 'not', '$parsed'])).to eq(".\\test.exe '--%' not '$parsed'")
    end
      
    it 'should not split comma args' do
      expect(described_class.to_cmd([".\\test.exe"] + ['arg1,notarg2'])).to eq(".\\test.exe 'arg1,notarg2'")
    end

    it 'should handle empty strings' do
      expect(described_class.to_cmd([".\\test.exe"] + ['', 'a', '', 'b'])).to eq(".\\test.exe '\"\"' a '\"\"' b")
    end

    it 'should quote newlines, carriage returns and tabs' do
      # A bare newline ends a PowerShell statement/pipeline, so it must be quoted to
      # avoid an unquoted argument letting a second statement run.
      expect(described_class.to_cmd(['.\\test.exe'] + ["a\nb"])).to eq(".\\test.exe 'a\nb'")
      expect(described_class.to_cmd(['nslookup'] + ["example.com\nwhoami"])).to eq("nslookup 'example.com\nwhoami'")
      expect(described_class.to_cmd(['.\\test.exe'] + ["a\rb"])).to eq(".\\test.exe 'a\rb'")
      expect(described_class.to_cmd(['.\\test.exe'] + ["a\tb"])).to eq(".\\test.exe 'a\tb'")
    end

    it 'should quote vertical tabs and form feeds' do
      expect(described_class.to_cmd(['.\\test.exe', "a\vb"])).to eq(".\\test.exe 'a\vb'")
      expect(described_class.to_cmd(['.\\test.exe', "a\fb"])).to eq(".\\test.exe 'a\fb'")
    end

    it 'should quote pipes' do
      expect(described_class.to_cmd(['.\\test.exe', 'a|whoami'])).to eq(".\\test.exe 'a|whoami'")
      expect(described_class.to_cmd(['.\\test.exe', '|', 'whoami'])).to eq(".\\test.exe '|' whoami")
    end

    it 'should double trailing backslashes when the argument contains whitespace' do
      [' ', "\t", "\v", "\f", "\n", "\r"].each do |char|
        expect(described_class.to_cmd(['.\\test.exe', "a#{char}b\\"])).to eq(".\\test.exe 'a#{char}b\\\\'")
      end
    end

    it 'should not double backslashes before a newline inside the argument' do
      expect(described_class.to_cmd(['.\\test.exe', "a\\\nb"])).to eq(".\\test.exe 'a\\\nb'")
    end

    it 'should not double trailing backslashes when the argument has no whitespace' do
      expect(described_class.to_cmd(['.\\test.exe', 'C:\\temp\\'])).to eq('.\\test.exe C:\\temp\\')
    end
  end
end
