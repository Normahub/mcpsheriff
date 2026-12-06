class Mcpsheriff < Formula
  desc "Offline zero-LLM security auditor for MCP servers, skills, and hooks"
  homepage "https://normahubcc.github.io/mcpsheriff/"
  version "2.0.3"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.3/mcpsheriff-macos-arm64"
      sha256 "0f2c1f8be863875906b27c2341484c9dc0af843b1bf125f89e7bff60c93bd7ab"
    end

    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.3/mcpsheriff-2.0.3.tar.gz"
      sha256 "7248d68c933a052ecfe0289955bafdbb9ff5f6951de08ff13910b4d4fb7b8d86"
      depends_on "python@3.12"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.3/mcpsheriff-linux-x64"
      sha256 "d7b8158825bdcaf864033615c221ef7f515a89833c00bd06e1c65287a0b21da9"
    end

    on_arm do
      url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.3/mcpsheriff-linux-arm64"
      sha256 "1fd9c1acba67dc2c33dd14f1eba41ec44dc6933a76dceb8637c72ff3672529ee"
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
    assert_match "mcpsheriff 2.0.3", shell_output("#{bin}/mcpsheriff version")
    assert_match "MCP-SKILL-001", shell_output("#{bin}/mcpsheriff list-checks")
  end
end
