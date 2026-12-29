"""Build-only checks for the two worker targets. Run with networking disabled."""
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess
import sys


def check_packages(expected: str, *, root: Path = Path("/")) -> None:
    if expected not in {"absent", "present"}:
        raise ValueError("expected absent or present")
    if not shutil.which("naabu"):
        raise RuntimeError("Missing shared Naabu binary")
    packages = set(subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Package}\\n"], text=True,
    ).splitlines())
    data = root / "usr/share/nmap"
    if expected == "present":
        if "nmap" not in packages or not shutil.which("nmap"):
            raise RuntimeError("Default worker is missing Nmap")
        if not (data / "nmap-service-probes").is_file() or not any((data / "scripts").glob("*.nse")):
            raise RuntimeError("Default worker is missing service probes or NSE scripts")
        if not (root / "app/capabilities/nse_http.nse").is_file():
            raise RuntimeError("Default worker is missing ShakerScan's NSE script")
        return

    forbidden = {"nmap", "nmap-common", "ncat", "nping", "ndiff", "zenmap"}
    installed = packages & forbidden
    binaries = {name for name in forbidden if shutil.which(name)}
    if installed or binaries:
        raise RuntimeError(f"Unexpected Nmap packages or executables: {sorted(installed | binaries)}")
    for directory in (data, root / "usr/local/share/nmap", root / "opt/nmap"):
        if directory.exists() or directory.is_symlink():
            raise RuntimeError(f"Unexpected Nmap directory: {directory}")
    # Catch a manual copy outside PATH or an extracted data bundle outside its
    # usual directory. An error walking the image must also fail the build.
    files = subprocess.check_output([
        "find", str(root), "-xdev", "(", "-type", "f", "-o", "-type", "l", ")",
        "(", "-name", "nmap", "-o", "-name", "nmap-service-probes", "-o",
        "-name", "nmap-os-db", "-o", "-name", "nse_main.lua", "-o", "-name", "*.nse", ")",
        "-print", "-quit",
    ], text=True)
    if files:
        raise RuntimeError(f"Unexpected Nmap file: {files.strip()}")


def check_saved_services() -> None:
    """Replay synthetic stored rows through the shipped inventory and matcher."""
    from exposure.service_intel import enrich_service
    from exposure.service_inventory import build_inventory
    from exposure.service_sources import device_source
    from scanner_tools.device_advisories import match_advisories

    now = datetime(2026, 12, 21, tzinfo=timezone.utc)
    target = {"kind": "device", "id": "fixture", "locator": "192.0.2.1"}
    advisory = {"advisory_id": "CVE-2026-1000", "product": "Example",
                "cpe": "cpe:/a:example:example", "version_end_excluding": "2.0"}
    for provider in ("nmap", "native_protocol_adapters"):
        source = device_source({
            "id": "saved", "last_seen_at": now, "observed_address": target["locator"],
            "state": "open", "transport": "tcp", "port": 1234, "service_name": "example",
            "product": "Example", "version": "1.2",
            "cpe": "cpe:/a:example:example:1.2" if provider == "nmap" else None,
            "field_sources": {"product": provider, "version": provider},
        })
        rows, rejected = build_inventory(target, [source], now=now)
        row, = rows
        if rejected or (row["service"], row["product"], row["version"]) != ("example", "Example", "1.2"):
            raise RuntimeError(f"Saved {provider} service identity did not survive projection")
        if row["components"][0]["claims"]["version"]["provider"] != provider:
            raise RuntimeError(f"Incorrect version attribution for {provider}")
        enrich_service(row, {"status": "available", "advisories": [advisory]}, match_advisories)
        candidate, = row["cve_candidates"]
        if (candidate["id"] != advisory["advisory_id"] or candidate["applicability"] != "candidate"
                or row["findings"]):
            raise RuntimeError(f"Unexpected saved {provider} advisory result")


if __name__ == "__main__":
    check_packages(sys.argv[1])
    check_saved_services()
    print(f"Verified worker with Nmap {sys.argv[1]} and offline service/advisory reporting")
