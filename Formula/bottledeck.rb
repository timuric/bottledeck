class Bottledeck < Formula
  desc "Zero-touch multi-harness telemetry, Ratatui dashboard, and bottleneck analyzer for coding agents"
  homepage "https://github.com/timuric/bottledeck"
  version "0.6.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/timuric/bottledeck/releases/download/v0.6.0/bottledeck-v0.6.0-aarch64-apple-darwin.tar.gz"
      sha256 "4c04009c22e91592c99cda3805fdd497c86c7f9e3775bd2c2c2a2cc911fc2fdb"
    else
      url "https://github.com/timuric/bottledeck/releases/download/v0.6.0/bottledeck-v0.6.0-x86_64-apple-darwin.tar.gz"
      sha256 "b7f018e04f6df3e21a78bca4299621e7805a307f92154cfb3eda38e3e67d450e"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/timuric/bottledeck/releases/download/v0.6.0/bottledeck-v0.6.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "e344309de1fef43080133e6fd3136cb3cd1d3cb2037045f9fd1480c9b023e79a"
    else
      url "https://github.com/timuric/bottledeck/releases/download/v0.6.0/bottledeck-v0.6.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "b3f86d0434ca9d43e10a3540ffbadd48f3c40e8f8142d85ed97f39e06fbf697f"
    end
  end

  def install
    bin.install "bottledeck"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/bottledeck --version")
  end
end
