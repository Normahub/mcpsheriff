class Mcpsheriff < Formula
  desc "Offline zero-LLM security auditor for MCP servers, skills, and hooks"
  homepage "https://normahubcc.github.io/mcpsheriff/"
  version "2.0.5"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.5/mcpsheriff-macos-arm64"
      sha256 "1df9c2e85daa8b94c2c4154355a8292fa2157fb85e1e4783c00fc37fafb06c4f"
    end

    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.5/mcpsheriff-2.0.5.tar.gz"
      sha256 "d41968ba89eba9c4b93931b25b3d9d3156d7758fd12a54f02590a3e02f72e3c3"
      depends_on "python@3.12"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.5/mcpsheriff-linux-x64"
      sha256 "0a6b9341a3e52d41438b4a17feb91da26937006a6df083425e04f648f97fa821"
    end

    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.5/mcpsheriff-linux-arm64"
      sha256 "10842655ae8bc7333efcf7af3c7d8d1a41abd99a0d6577856a5b9473b2010e31"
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
    assert_match "mcpsheriff 2.0.5", shell_output("#{bin}/mcpsheriff version")
    assert_match "MCP-SKILL-001", shell_output("#{bin}/mcpsheriff list-checks")
  end
end
