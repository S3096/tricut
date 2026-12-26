class Tricut < Formula
  desc "AI Agent & MCP Full-Stack Security Auditor with Lethal Trifecta Min-Cut Hardening"
  homepage "https://github.com/S3096/tricut"
  version "1.2.1"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_darwin_arm64.tar.gz"
      sha256 "0152810bbd35d923072808f024f1dd082b09e4b1f178609b5f8f6de6c263c38c"
    else
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_darwin_amd64.tar.gz"
      sha256 "551941d6cc5c549dd2ee10c2d0685a07aa1d2661b50eb8b8e4a184f1e10b78a4"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_linux_arm64.tar.gz"
      sha256 "55e711bf3b1b6a0cbc247d367fa2331d864b3d87d94e5c8529f74dda66c3b86f"
    else
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_linux_amd64.tar.gz"
      sha256 "3bc80c03b13d9b80c4b6b54409a5e6982a5550c1fa2ace62814e4addc148c0e1"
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
