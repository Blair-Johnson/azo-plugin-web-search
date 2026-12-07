"""Install-time workspace setup for azo-plugin-web-search.

Fetches the Camoufox browser binary and pinned fpgen model cleanly during
``azo-plugin install``:
- Skips re-downloading when a compatible Camoufox binary is already cached.
- Uses ``camoufox fetch`` when ``GITHUB_TOKEN`` is set or GitHub's REST API is
  within rate limits.
- Falls back to the direct pinned GitHub Releases download URL (from
  ``camoufox/browser-pin.json``) when ``api.github.com`` returns HTTP 403 rate
  limit exceeded, avoiding failures on shared NAT / campus / corporate IPs.
"""

from __future__ import annotations

import os
import subprocess
import sys


def _is_camoufox_installed() -> bool:
    try:
        from camoufox.pkgman import camoufox_path

        path = camoufox_path(download_if_missing=False)
        return path.exists()
    except Exception:
        return False


def _install_pinned_direct() -> None:
    from camoufox.browser_pin import load_pin
    from camoufox.fpgen_model import ensure_fpgen_model
    from camoufox.multiversion import install_versioned
    from camoufox.pkgman import (
        OS_NAME,
        CamoufoxFetcher,
        RepoConfig,
        ensure_browser_profile_dir,
    )

    ensure_fpgen_model()
    pin = load_pin()
    if pin is None:
        raise RuntimeError(
            "Camoufox package has no pinned browser release and api.github.com is rate-limited. "
            "Set GITHUB_TOKEN and re-run `azo-plugin install`."
        )
    cfg = RepoConfig.find_by_name(pin.repo_name) or RepoConfig.get_default()
    arch = cfg.get_arch()
    asset_name = cfg.pattern.format(
        name="camoufox",
        version=pin.version,
        build=pin.build,
        os=OS_NAME,
        arch=arch,
    )
    direct_url = f"https://github.com/{pin.repo}/releases/download/{pin.tag}/{asset_name}"
    print(f"Fetching pinned Camoufox build directly (avoiding api.github.com rate limit): {direct_url}")

    class _DirectFetcher:
        download_file = staticmethod(CamoufoxFetcher.download_file)

        def __init__(self) -> None:
            self.github_repo = pin.repo
            self.version = pin.version
            self.build = pin.build
            self.verstr = f"{pin.version}-{pin.build}"
            self.url = direct_url
            self.is_prerelease = False
            self._selected_version = None
            self.installed_interface = 1
            self.installed_sha256 = None
            self.installed_created_at = None

    install_versioned(_DirectFetcher(), replace=False)
    ensure_browser_profile_dir()


def main() -> int:
    from camoufox.fpgen_model import ensure_fpgen_model

    ensure_fpgen_model()
    if _is_camoufox_installed():
        print("Camoufox browser binary is already installed.")
        return 0

    # Try upstream `camoufox fetch` first when GITHUB_TOKEN is available so we
    # also get release SHA256 metadata from the GitHub API.
    if os.environ.get("GITHUB_TOKEN"):
        proc = subprocess.run([sys.executable, "-m", "camoufox", "fetch"], check=False)
        if proc.returncode == 0 and _is_camoufox_installed():
            return 0
        print("Upstream `camoufox fetch` failed; falling back to direct pinned release download...")

    _install_pinned_direct()
    if not _is_camoufox_installed():
        raise RuntimeError("Camoufox installation finished but browser binary was not found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
