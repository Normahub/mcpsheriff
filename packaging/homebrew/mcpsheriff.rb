class Mcpsheriff < Formula
  desc "Offline zero-LLM security auditor for MCP servers, skills, and hooks"
  homepage "https://normahubcc.github.io/mcpsheriff/"
  version "2.0.5"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.5/mcpsheriff-macos-arm64"
      sha256 "f28127a0ce1d887ffb9682322d0cfa4a58339ff120261d2e0ef279c07ae9e51d"
    end

    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.5/mcpsheriff-2.0.5.tar.gz"
      sha256 "8f83a0e1f5c5fc28105eb1303727ab1327cd7a99d3576b3cd3487e2e55a53fdc"
      depends_on "python@3.12"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.5/mcpsheriff-linux-x64"
      sha256 "92da700aa7bbf4c55e9016ffcda304c001f467f8fbc8428796e363509e2e4a1c"
    end

    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.5/mcpsheriff-linux-arm64"
      sha256 "2284dd7ec2ecc97aaf75ff4b40039d9f39afe6ed4d8ab3e51962d0451ed444fc"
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
