# Homebrew formula for osint-platform.
#
# Because the core has ZERO third-party dependencies, this formula needs no
# `resource` blocks — it just builds the package into its own virtualenv.
#
# To ship it:
#   1. Cut a GitHub release tag (e.g. v0.1.0) so the tarball URL below resolves.
#   2. Fill in `sha256` with:  brew fetch --build-from-source ./osint-platform.rb
#      (or `shasum -a 256` of the release tarball).
#   3. Publish a tap repo named `homebrew-tap`, then users run:
#        brew tap osint-platform/tap
#        brew install osint-platform
class OsintPlatform < Formula
  include Language::Python::Virtualenv

  desc "Local-first, passive-by-default OSINT toolkit for your terminal"
  homepage "https://github.com/osint-platform/osint-platform"
  url "https://github.com/osint-platform/osint-platform/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "osint-platform", shell_output("#{bin}/osint version")
    output = shell_output("#{bin}/osint ioc - <<< 'evil[.]com 1.2.3.4'")
    assert_match "domain", output
  end
end
