class Tricut < Formula
  desc "AI Agent & MCP Full-Stack Security Auditor with Lethal Trifecta Min-Cut Hardening"
  homepage "https://github.com/S3096/tricut"
  version "1.0.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_darwin_arm64.tar.gz"
      sha256 "7cf855d1cf34be3a81afe095cf8ecc5308598000adbdbda19e22bce6d4dde436"
    else
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_darwin_amd64.tar.gz"
      sha256 "991e2053f789ae5da69ae5e2eaec8cc2e875a4837fb9cdd7dbfba8f5b1659b39"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_linux_arm64.tar.gz"
      sha256 "e6f09a42184418e897d70a84e27f2319e8c55bcb70aca489b79a19f080f2f0e7"
    else
      url "https://github.com/S3096/tricut/releases/download/v#{version}/tricut_#{version}_linux_amd64.tar.gz"
      sha256 "985addb7e82555fa06ca5a4e03cfe5c6e63d367616bbb8b4e6525560cc79111c"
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
