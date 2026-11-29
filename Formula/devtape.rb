class Devtape < Formula
  desc "Record, scrub, rewind, and inspect terminal and AI-agent sessions"
  homepage "https://sayyidsh.github.io/devtape/"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/sayyidsh/devtape/releases/download/v0.6.0/devtape-aarch64-apple-darwin.tar.gz"
      sha256 "70c84f124f1033c7c1ff3ee4440df46a875c3f9c7627ea65f07f6aa5697643e0"
    end
    on_intel do
      url "https://github.com/sayyidsh/devtape/releases/download/v0.6.0/devtape-x86_64-apple-darwin.tar.gz"
      sha256 "4afaf8b7e317cbbfe40008f9c06848e86324c0dc836869fe6040c02522e17b72"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/sayyidsh/devtape/releases/download/v0.6.0/devtape-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "32ea8c25cedc5c023782148a1c84ea62a7b4d5d5d2e8d5e80bfc167818116615"
    end
  end

  def install
    bin.install "devtape"
  end

  test do
    system bin/"devtape", "doctor"
  end
end
