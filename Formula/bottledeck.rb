class Bottledeck < Formula
  desc "Zero-touch multi-harness telemetry, Ratatui dashboard, and bottleneck analyzer for coding agents"
  homepage "https://github.com/timuric/bottledeck"
  version "0.8.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/timuric/bottledeck/releases/download/v0.8.0/bottledeck-v0.8.0-aarch64-apple-darwin.tar.gz"
      sha256 "395cd216d5bc2946cb6236bc63abf9f10e0d9eba9a1e3acee76f55f8a99dec66"
    else
      url "https://github.com/timuric/bottledeck/releases/download/v0.8.0/bottledeck-v0.8.0-x86_64-apple-darwin.tar.gz"
      sha256 "6fbbc020236acc8406d4d240088f0bfd1d23e7bd000cd3297b35b3da8b50b781"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/timuric/bottledeck/releases/download/v0.8.0/bottledeck-v0.8.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "b6b1210390daa065bc70031ec19f46fc17d615c66e63fdfe3b51b4b128649359"
    else
      url "https://github.com/timuric/bottledeck/releases/download/v0.8.0/bottledeck-v0.8.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "930e0cc37e4826913e6be648a8d0c6f09a6912d920ada11926d28a33dc1b8307"
    end
  end

  def install
    bin.install "bottledeck"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/bottledeck --version")
  end
end
