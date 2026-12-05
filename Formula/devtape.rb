class Devtape < Formula
  desc "Record, scrub, rewind, and inspect terminal and AI-agent sessions"
  homepage "https://sayyidsh.github.io/devtape/"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/sayyidsh/devtape/releases/download/v0.7.1/devtape-aarch64-apple-darwin.tar.gz"
      sha256 "b9e21fd9d33b234567181457cf183e398f057767ecdf87ecd9793f04c7b01e66"
    end
    on_intel do
      url "https://github.com/sayyidsh/devtape/releases/download/v0.7.1/devtape-x86_64-apple-darwin.tar.gz"
      sha256 "e87ed7b251de53d6928f278bbe1c0d0bfda834037befacac17199edbafe9d505"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/sayyidsh/devtape/releases/download/v0.7.1/devtape-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "7680b3f9de9587501944ae885d1be5e7ba2768d107aa7cfa2152d1bde387edad"
    end
  end

  def install
    bin.install "devtape"
  end

  test do
    system bin/"devtape", "doctor"
  end
end
