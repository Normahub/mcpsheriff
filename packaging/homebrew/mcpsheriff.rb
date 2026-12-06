class Mcpsheriff < Formula
  desc "Deterministic zero-LLM security & conformance auditor for MCP servers, skills, and hooks"
  homepage "https://normahubcc.github.io/mcpsheriff/"
  version "2.0.2"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.2/mcpsheriff-macos-arm64"
      sha256 "PENDING_V2_0_2_RELEASE_SHA256SUMS"
    end

    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.2/mcpsheriff-2.0.2.tar.gz"
      sha256 "PENDING_V2_0_2_RELEASE_SHA256SUMS"
      depends_on "python@3.12"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.2/mcpsheriff-linux-x64"
      sha256 "PENDING_V2_0_2_RELEASE_SHA256SUMS"
    end

    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.2/mcpsheriff-linux-arm64"
      sha256 "PENDING_V2_0_2_RELEASE_SHA256SUMS"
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
