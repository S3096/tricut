class Tricut < Formula
  desc "AI Agent & MCP Full-Stack Security Auditor with Lethal Trifecta Min-Cut Hardening"
  homepage "https://github.com/S3096/tricut"
  version "1.1.1"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_darwin_arm64.tar.gz"
      sha256 "7c4d7c76009a3c0e9dd9e929ae4055439aa660842fe7a5272684b969ea6967c8"
    else
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_darwin_amd64.tar.gz"
      sha256 "d886e8e167ea3958b2d9d4901da8bd46841c21d3c32ab6256724b7c2b1dfcb9e"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_linux_arm64.tar.gz"
      sha256 "ee90a96a5fdd136c890fecb82a5adb91d971d607cc7788b0a4c38878a5a00586"
    else
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_linux_amd64.tar.gz"
      sha256 "7b54b71f015b7845991b88bbf8d68c66db9ab54725f70652dd9cb0b93f3f8108"
    end
  end

  def install
    bin.install "tricut"
  end

  test do
    assert_match "tricut", shell_output("#{bin}/tricut version")
    assert_match "80/80", shell_output("#{bin}/tricut redteam")
  end
end
