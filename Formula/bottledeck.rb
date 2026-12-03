class Bottledeck < Formula
  desc "Zero-touch multi-harness telemetry, Ratatui dashboard, and bottleneck analyzer for coding agents"
  homepage "https://github.com/timuric/bottledeck"
  version "0.7.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/timuric/bottledeck/releases/download/v0.7.0/bottledeck-v0.7.0-aarch64-apple-darwin.tar.gz"
      sha256 "cbc27207d481162271bce7d4e8041dbe0d87b931a80cd3991029bc56b772db26"
    else
      url "https://github.com/timuric/bottledeck/releases/download/v0.7.0/bottledeck-v0.7.0-x86_64-apple-darwin.tar.gz"
      sha256 "0d25deb937545dcf2afc12efb23c30a4fca91421006330c40161ab49b3eafaf5"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/timuric/bottledeck/releases/download/v0.7.0/bottledeck-v0.7.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "98e7e9751b5c08dab995204ac1c6aa4f8a90926cd16a80c499088d5097299c16"
    else
      url "https://github.com/timuric/bottledeck/releases/download/v0.7.0/bottledeck-v0.7.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "8780cbcc8449986d34f3eff7305372ba8bcb1b87609c06a8711873f1e5ff36db"
    end
  end

  def install
    bin.install "bottledeck"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/bottledeck --version")
  end
end
