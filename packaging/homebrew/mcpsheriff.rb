class Mcpsheriff < Formula
  include Language::Python::Virtualenv

  desc "Deterministic zero-LLM security & conformance auditor for MCP servers, skills, and hooks"
  homepage "https://normahubcc.github.io/mcpsheriff/"
  url "https://github.com/normahubcc/mcpsheriff/releases/download/v2.0.0/mcpsheriff-2.0.0.tar.gz"
  sha256 "5bcbd33865b9836cf9ec64b5bc10988e01dae34d96d52f983d2bbbbb079b9235"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_create(libexec, "python3.12")
    system libexec/"bin/pip", "install", "--no-cache-dir", "mcpsheriff==2.0.0"
    bin.install_symlink libexec/"bin/mcpsheriff"
  end

  test do
    assert_match "mcpsheriff 2.0.0", shell_output("#{bin}/mcpsheriff version")
    assert_match "MCP-SKILL-001", shell_output("#{bin}/mcpsheriff list-checks")
  end
end
