class Mcpsheriff < Formula
  desc "Deterministic zero-LLM security & conformance auditor for MCP servers, skills, and hooks"
  homepage "https://normahubcc.github.io/mcpsheriff/"
  version "2.0.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.1/mcpsheriff-macos-arm64"
      sha256 "d138c4f5cea2c45e4fe7b217997f7d35e6ebfeb8596f0bdcbc848a18320f0325"
    end

    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.1/mcpsheriff-2.0.1.tar.gz"
      sha256 "3c9dd9530c5fa4e59017e96c94f9705a15c4ecb90439228364638c60ebe5b59d"
      depends_on "python@3.12"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.1/mcpsheriff-linux-x64"
      sha256 "f3145c41974a20affad1f881bcb27115f1c28b9ada9b685b8392be9555238e9d"
    end

    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.1/mcpsheriff-2.0.1.tar.gz"
      sha256 "3c9dd9530c5fa4e59017e96c94f9705a15c4ecb90439228364638c60ebe5b59d"
      depends_on "python@3.12"
    end
  end

  def install
    if OS.mac? && Hardware::CPU.arm?
      bin.install "mcpsheriff-macos-arm64" => "mcpsheriff"
    elsif OS.linux? && Hardware::CPU.intel?
      bin.install "mcpsheriff-linux-x64" => "mcpsheriff"
    else
      system Formula["python@3.12"].opt_bin/"python3.12", "-m", "venv", libexec
      system libexec/"bin/pip", "install", "--no-cache-dir", buildpath
      bin.install_symlink libexec/"bin/mcpsheriff"
    end
  end

  test do
    assert_match "mcpsheriff 2.0.1", shell_output("#{bin}/mcpsheriff version")
    assert_match "MCP-SKILL-001", shell_output("#{bin}/mcpsheriff list-checks")
  end
end
