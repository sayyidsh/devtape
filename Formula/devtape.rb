class Devtape < Formula
  desc "Record, scrub, rewind, and inspect terminal and AI-agent sessions"
  homepage "https://sayyidsh.github.io/devtape/"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/sayyidsh/devtape/releases/download/v0.5.0/devtape-aarch64-apple-darwin.tar.gz"
      sha256 "65db7719f6fbeb25f2df17b127589197ae4dce123fe7369fe239663eadaa8b9a"
    end
    on_intel do
      url "https://github.com/sayyidsh/devtape/releases/download/v0.5.0/devtape-x86_64-apple-darwin.tar.gz"
      sha256 "e6e31b6cde70cb3a19d5427c2a63bb3a00166c4b2eb03fc067ff894a177410f0"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/sayyidsh/devtape/releases/download/v0.5.0/devtape-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "45317bb3ee8760561bd254b0eaa1e579915dc064a5e52030d97270e99af5edf8"
    end
  end

  def install
    bin.install "devtape"
  end

  test do
    system bin/"devtape", "doctor"
  end
end
