class Mcpsheriff < Formula
  desc "Deterministic zero-LLM security & conformance auditor for MCP servers, skills, and hooks"
  homepage "https://normahubcc.github.io/mcpsheriff/"
  version "2.0.2"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.2/mcpsheriff-macos-arm64"
      sha256 "47dceaab08228792f2b350384ae4b3ec82c2c1a1781b0a92c037e75b1126fa33"
    end

    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.2/mcpsheriff-2.0.2.tar.gz"
      sha256 "4670ab40f8f4fe39b2f4c62947bbc77aa50c43a1f47729dc02d7eb27c04d1f07"
      depends_on "python@3.12"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.2/mcpsheriff-linux-x64"
      sha256 "20c3bac24ffc132a51cd7a0fd2a6a38b5cac2ec075e3f50c9940cd0486602170"
    end

    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.2/mcpsheriff-linux-arm64"
      sha256 "7f90b49785463f63ee3b45291c3ab5d73ed3e58a05e4048ce5c3239feb81fa4c"
    end
  end

  def install
    if OS.mac? && Hardware::CPU.arm?
      bin.install "mcpsheriff-macos-arm64" => "mcpsheriff"
    elsif OS.linux? && Hardware::CPU.intel?
      bin.install "mcpsheriff-linux-x64" => "mcpsheriff"
    elsif OS.linux? && Hardware::CPU.arm?
      bin.install "mcpsheriff-linux-arm64" => "mcpsheriff"
    else
      system Formula["python@3.12"].opt_bin/"python3.12", "-m", "venv", libexec
      system libexec/"bin/pip", "install", "--no-cache-dir", buildpath
      bin.install_symlink libexec/"bin/mcpsheriff"
    end
  end

  test do
    assert_match "mcpsheriff 2.0.2", shell_output("#{bin}/mcpsheriff version")
    assert_match "MCP-SKILL-001", shell_output("#{bin}/mcpsheriff list-checks")
  end
end
