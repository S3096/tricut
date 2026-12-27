class Tricut < Formula
  desc "AI Agent & MCP Full-Stack Security Auditor with Lethal Trifecta Min-Cut Hardening"
  homepage "https://github.com/S3096/tricut"
  version "1.2.2"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_darwin_arm64.tar.gz"
      sha256 "572c01baf138adef9465c35bd3cb43e508d928fb743510bff352696fbc8c9408"
    else
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_darwin_amd64.tar.gz"
      sha256 "0fefc9064a6327449472b3a7b474df67d604b25d518704de942296df49fc3687"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_linux_arm64.tar.gz"
      sha256 "b87b205029ca001e784e30874ad542e42f26256c0a459d972e64cf1968db3c8e"
    else
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_linux_amd64.tar.gz"
      sha256 "95a1c2e1a8cafb22988f91b2304fbead7fb237c9c2bdf485de00d0e55d7b91ea"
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
