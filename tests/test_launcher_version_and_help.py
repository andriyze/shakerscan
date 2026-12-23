"""The launcher answers `version` like the client does, and its help starts with the banner."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def install(tmp_path):
    """A minimal release tree: the launcher, the helper it sources, and a VERSION file."""
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scanner.sh", tmp_path / "scanner.sh")
    shutil.copy(ROOT / "scripts" / "upgrade_safety.sh", tmp_path / "scripts" / "upgrade_safety.sh")
    (tmp_path / "VERSION").write_text("9.8.7\n", encoding="utf-8")
    return tmp_path


def _run(install, *args):
    return subprocess.run(
        ["bash", str(install / "scanner.sh"), *args],
        cwd=install, env={"PATH": "/usr/bin:/bin", "HOME": str(install)},
        capture_output=True, text=True, timeout=60,
    )


@pytest.mark.parametrize("command", ["version", "--version", "-V"])
def test_version_prints_the_installed_release(install, command):
    result = _run(install, command)
    assert result.returncode == 0, result.stdout + result.stderr
    # An installed release is not a git checkout, so there is no source revision to print.
    assert "shakerscan engine 9.8.7\n" in result.stdout
    assert "Unknown command" not in result.stdout


def test_help_starts_with_the_banner_and_lists_lan_with_the_options(install):
    result = _run(install, "help")
    assert result.returncode == 0
    output = result.stdout
    assert output.index("ShakerScan - Open Source Edition") < output.index("Usage:")
    assert "Trusted LAN:" not in output.split("Usage:")[0]
    options = output.split("Options:", 1)[1]
    assert "--lan" in options and "--bind-host" in options
    assert "  version  " in output.split("Options:", 1)[0]


def test_secrets_reaches_the_product_cli_and_is_in_the_help(install):
    """2.10 acceptance (D2): `shakerscan secrets` printed "Unknown command" on an installed engine
    although the release notes promise it."""
    (install / "scripts" / "v2_cli.py").write_text("", encoding="utf-8")
    bin_dir = install / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").write_text('#!/bin/sh\necho "python3 $*"\n', encoding="utf-8")
    (bin_dir / "python3").chmod(0o755)
    result = subprocess.run(
        ["bash", str(install / "scanner.sh"), "secrets", "list", "t-1"],
        cwd=install, env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(install)},
        capture_output=True, text=True, timeout=60,
    )
    assert "Unknown command" not in result.stdout + result.stderr
    assert "scripts/v2_cli.py --api-url" in result.stdout and result.stdout.rstrip().endswith("secrets list t-1")
    assert "  secrets <cmd>  " in _run(install, "help").stdout


def test_secrets_help_is_the_commands_own(install):
    """Review F7: `shakerscan secrets --help` printed the launcher's global help."""
    (install / "scripts" / "v2_cli.py").write_text("", encoding="utf-8")
    bin_dir = install / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").write_text('#!/bin/sh\necho "python3 $*"\n', encoding="utf-8")
    (bin_dir / "python3").chmod(0o755)
    result = subprocess.run(
        ["bash", str(install / "scanner.sh"), "secrets", "--help"],
        cwd=install, env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(install)},
        capture_output=True, text=True, timeout=60,
    )
    assert result.stdout.rstrip().endswith("secrets --help"), result.stdout[-300:]


def _record(install, python_stub, *args):
    bin_dir = install / "bin"
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / "python3").write_text(python_stub, encoding="utf-8")
    (bin_dir / "python3").chmod(0o755)
    return subprocess.run(
        ["bash", str(install / "scanner.sh"), "record", *args],
        cwd=install, env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(install)},
        capture_output=True, text=True, timeout=60,
    )


def test_record_hands_off_to_an_installed_client_pointed_at_this_instance(install):
    """`record` runs in the client (a browser on this machine); the launcher has none of its own."""
    # The import probe (`-c 'import shakerscan.record, playwright'`) succeeds; `-m` echoes.
    stub = '#!/bin/sh\nif [ "$1" = "-c" ]; then exit 0; fi\necho "python3 $*"\n'
    result = _record(install, stub, "https://app.example.test", "--name", "Walk")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Unknown command" not in result.stdout + result.stderr
    line = result.stdout.strip().splitlines()[-1]
    assert line.startswith("python3 -m shakerscan record --url http")
    assert line.endswith("https://app.example.test --name Walk")
    assert "  record <target>  " in _run(install, "help").stdout


def test_record_without_the_client_names_the_install_commands(install):
    stub = '#!/bin/sh\nif [ "$1" = "-c" ]; then exit 1; fi\necho "python3 $*"\n'
    result = _record(install, stub, "https://app.example.test")
    assert result.returncode == 2
    assert "pipx install --force 'shakerscan[record]'" in result.stderr
    assert "run this command again" in result.stderr
    assert "python3 -m shakerscan" not in result.stdout
    assert "Unknown command" not in result.stdout + result.stderr


# A client interpreter stub: `-c` probes answer per module (the Chromium check is the one that
# starts sync_playwright); `-m` echoes what it was asked to run.
def _client_stub(name, *, chromium_rc=0):
    return (
        "#!/bin/sh\n"
        'if [ "$1" = "-c" ]; then\n'
        '  case "$2" in\n'
        f"    *sync_playwright*) exit {chromium_rc} ;;\n"
        "    *) exit 0 ;;\n"
        "  esac\n"
        "fi\n"
        f'echo "{name} $*"\n'
    )


def _no_system_client():
    return '#!/bin/sh\nif [ "$1" = "-c" ]; then exit 1; fi\necho "python3 $*"\n'


def test_record_finds_a_client_installed_by_pipx(install):
    """The documented install (pipx) keeps the client out of the system python3."""
    venv_python = install / ".local" / "pipx" / "venvs" / "shakerscan" / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.write_text(_client_stub("pipx-python"), encoding="utf-8")
    venv_python.chmod(0o755)
    result = _record(install, _no_system_client(), "https://app.example.test")
    assert result.returncode == 0, result.stdout + result.stderr
    line = result.stdout.strip().splitlines()[-1]
    assert line.startswith("pipx-python -m shakerscan record --url http")
    assert line.endswith("https://app.example.test")


def test_record_finds_the_client_behind_a_shakerscan_command_on_path(install):
    client_python = install / "venv" / "bin" / "python"
    client_python.parent.mkdir(parents=True)
    client_python.write_text(_client_stub("venv-python"), encoding="utf-8")
    client_python.chmod(0o755)
    bin_dir = install / "bin"
    bin_dir.mkdir()
    (bin_dir / "shakerscan").write_text(f"#!{client_python}\nimport sys\n", encoding="utf-8")
    (bin_dir / "shakerscan").chmod(0o755)
    result = _record(install, _no_system_client(), "t-1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip().splitlines()[-1].startswith("venv-python -m shakerscan record --url http")


def test_record_honors_homebrew_wrapper_and_exit_status(install):
    client = install / "bin" / "shakerscan"
    client.parent.mkdir()
    client.write_text('#!/bin/sh\nexport SHAKERSCAN_HOMEBREW=1\necho "brew $*"\nexit 1\n')
    client.chmod(0o755)
    result = _record(install, _no_system_client(), "t-1", "--json")
    assert result.returncode == 1
    assert "brew record --url http" in result.stdout
    assert result.stdout.strip().endswith("t-1 --json")


def test_record_ignores_a_shakerscan_command_that_is_not_a_python_client(install):
    # The unrelated npm `shakerscan` CLI is a node script.
    bin_dir = install / "bin"
    bin_dir.mkdir()
    (bin_dir / "shakerscan").write_text("#!/usr/bin/env node\nconsole.log(1)\n", encoding="utf-8")
    (bin_dir / "shakerscan").chmod(0o755)
    result = _record(install, _no_system_client(), "t-1")
    assert result.returncode == 2
    assert "pipx install --force 'shakerscan[record]'" in result.stderr


def test_record_names_the_browser_download_with_the_clients_own_python(install):
    venv_python = install / ".local" / "pipx" / "venvs" / "shakerscan" / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.write_text(_client_stub("pipx-python", chromium_rc=3), encoding="utf-8")
    venv_python.chmod(0o755)
    result = _record(install, _no_system_client(), "https://app.example.test")
    assert result.returncode == 2
    assert f'"{venv_python}" -m playwright install chromium' in result.stderr
    assert "-m shakerscan record" not in result.stdout


def test_banner_ascii_box_is_aligned_and_honors_skip_env(install):
    import re

    ansi = re.compile(r"\x1b\[[0-9;]*m")
    result = _run(install, "help")
    assert result.returncode == 0
    lines = [ansi.sub("", line) for line in result.stdout.splitlines()]
    top_idx = next(i for i, line in enumerate(lines) if line.startswith("╔") and line.endswith("╗"))
    box = lines[top_idx : top_idx + 3]
    assert len(box) == 3
    assert box[1].startswith("║") and box[1].endswith("║")
    assert box[2].startswith("╚") and box[2].endswith("╝")
    assert len(box[0]) == len(box[1]) == len(box[2]), f"Misaligned ASCII box: {box!r}"
    inner = box[1][1:-1]
    left_spaces = len(inner) - len(inner.lstrip(" "))
    right_spaces = len(inner) - len(inner.rstrip(" "))
    assert abs(left_spaces - right_spaces) <= 1, f"Title not centered in banner box: {box[1]!r}"

    skipped = subprocess.run(
        ["bash", str(install / "scanner.sh"), "help"],
        cwd=install,
        env={"PATH": "/usr/bin:/bin", "HOME": str(install), "SHAKERSCAN_SKIP_BANNER": "1"},
        capture_output=True, text=True, timeout=60,
    )
    assert skipped.returncode == 0
    assert "╔" not in skipped.stdout and "Usage:" in skipped.stdout


@pytest.mark.parametrize("update,started", [(0, 0), (0, 1), (1, 0), (1, 1)])
@pytest.mark.parametrize("override", [True, False])
def test_installer_summary_uses_configured_ports(tmp_path, update, started, override):
    (tmp_path / ".env").write_bytes(
        b"SHAKERSCAN_UI_PORT=9000\r\nSHAKERSCAN_UI_PORT = '13001' # local\r\n"
        b'SHAKERSCAN_API_PORT="18081"\r\n'
    )
    env = {"HOME": str(tmp_path), "SHAKERSCAN_HOME": str(tmp_path)}
    if override:
        env.update(SHAKERSCAN_UI_PORT="13002", SHAKERSCAN_API_PORT="18082")
    installer = (ROOT / "install" / "index.sh").read_text()
    functions = installer[:installer.index("\n}", installer.index("print_next_steps() {")) + 2]
    result = subprocess.run(
        ["sh", "-c", functions + f"\nIS_UPDATE={update} EXISTING_VERSION=1 release_version=2 "
         f"PATH_NEEDS_ACTIVATION=0 print_next_steps {started}"],
        env=env,
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 0, result.stderr
    assert f"http://localhost:{13002 if override else 13001}" in result.stdout
    assert "http://localhost:3000" not in result.stdout
    if update and started:
        assert f"http://localhost:{18082 if override else 18081}" in result.stdout
        assert "http://localhost:8080" not in result.stdout


def _nested_default(port, depth):
    return "${MISSING:-" * depth + port + "}" * depth


@pytest.mark.parametrize("settings", [
    pytest.param("SHAKERSCAN_UI_PORT=13001\nSHAKERSCAN_API_PORT=18081\n"
                 "APP_CONFIG[0]=\"notes\nSHAKERSCAN_UI_PORT=5555\nend\"\n"
                 "公司='notes\nSHAKERSCAN_API_PORT=5556\nend'", id="indexed-and-unicode-keys"),
    pytest.param("UI=013001\nAPI=000018081\nSHAKERSCAN_UI_PORT=$UI\nSHAKERSCAN_API_PORT=${API}",
                 id="padded-references"),
    pytest.param("SHAKERSCAN_UI_PORT=${MISSING:-000013001}\nSHAKERSCAN_API_PORT=${MISSING:-018081}",
                 id="padded-defaults"),
    pytest.param("PREFIX=000013\nSHAKERSCAN_UI_PORT=${MISSING:-$PREFIX}001\n"
                 "SHAKERSCAN_API_PORT=18${MISSING:-081}", id="padding-and-branch-boundaries"),
    *(pytest.param(f"SHAKERSCAN_UI_PORT={_nested_default('13001', depth)}\n"
                   f"SHAKERSCAN_API_PORT={_nested_default('18081', depth)}", id=f"depth-{depth}")
      for depth in (16, 17, 18, 24, 64)),
    "A=13001\nSHAKERSCAN_UI_PORT=${A:-${MISSING:?boom}}\nSHAKERSCAN_API_PORT=1${A:+8081}",
    "EMPTY=\nSHAKERSCAN_UI_PORT=${EMPTY+13001}\nSHAKERSCAN_API_PORT=${EMPTY:+5555}18081",
    "A=13001\nB=hello\nSHAKERSCAN_UI_PORT=${A:-${B}}\nSHAKERSCAN_API_PORT=${OFF:+${B}}18081",
    "A=13001\nMSG=missing\nSHAKERSCAN_UI_PORT=${A:?port $MSG}\nSHAKERSCAN_API_PORT=${OFF:-${A:+18081}}",
    'ML="line1\nline2"\nSHAKERSCAN_UI_PORT=${ML:+13001}\nSHAKERSCAN_API_PORT=${ML:+18081}',
    "SHAKERSCAN_UI_PORT=13001\nSHAKERSCAN_API_PORT=18081\n"
    "1NOTE='a\nSHAKERSCAN_UI_PORT=5555\nb'\n.NOTE=\"a\nSHAKERSCAN_API_PORT=5556\nb\"\n"
    "-NOTE='a\nSHAKERSCAN_UI_PORT=5557\nb'",
    "PORT=13001\nSHAKERSCAN_UI_PORT=${PORT:?port missing}\nSHAKERSCAN_API_PORT=${MISSING:-18081}",
    "PORT=13001\nSHAKERSCAN_UI_PORT=${PORT?missing}\nSHAKERSCAN_API_PORT=18081",
    "ENABLE=yes\nSHAKERSCAN_UI_PORT=${ENABLE:+13001}\nSHAKERSCAN_API_PORT=${ENABLE+18081}",
    "UI=13001\nSHAKERSCAN_UI_PORT=${WEB:-${UI}}\nSHAKERSCAN_API_PORT=${MISSING:-${OTHER:-18081}}",
    "UI=13001\nSHAKERSCAN_UI_PORT=${UI:-${MISSING:-3000}}\nSHAKERSCAN_API_PORT=18081",
    "\ufeffSHAKERSCAN_UI_PORT=13001\nSHAKERSCAN_API_PORT=18081",
    'SHAKERSCAN_UI_PORT=13001\nSHAKERSCAN_API_PORT=18081\nNOTES.LOG="x\nSHAKERSCAN_API_PORT=5555\ny"',
    "SHAKERSCAN_UI_PORT=13001\nSHAKERSCAN_API_PORT=18081\nSOME-MESSAGE='x\nSHAKERSCAN_UI_PORT=5555\ny'",
    "SHAKERSCAN_UI_PORT: 13001\nSHAKERSCAN_API_PORT: 18081",
    'WEB=13001\nBACK=18081\nSHAKERSCAN_UI_PORT=${WEB}\nSHAKERSCAN_API_PORT="$BACK"',
    'SHAKERSCAN_UI_PORT="13001"#local\nSHAKERSCAN_API_PORT=\'18081\'#local',
    "SHAKERSCAN_UI_PORT=13001\nSHAKERSCAN_API_PORT=18081\n"
    "NOTES='text\nSHAKERSCAN_UI_PORT=5555\nSHAKERSCAN_API_PORT=5556\nend'",
    'NOTES="text\nSHAKERSCAN_UI_PORT=5555\nend"\n'
    'SHAKERSCAN_UI_PORT=${SAVED_UI:-13001}\nSHAKERSCAN_API_PORT=${SAVED_API:-18081}',
])
def test_compose_ports_match_installer_and_launcher_probes(tmp_path, settings):
    (tmp_path / ".env").write_text(settings + "\n")
    env = {"HOME": str(tmp_path), "SHAKERSCAN_HOME": str(tmp_path), "SCRIPT_DIR": str(tmp_path)}
    installer = (ROOT / "install" / "index.sh").read_text()
    functions = installer[:installer.index("\n}", installer.index("print_next_steps() {")) + 2]
    summary = subprocess.check_output(
        ["sh", "-c", functions + "\nIS_UPDATE=1 EXISTING_VERSION=1 release_version=2 "
         "PATH_NEEDS_ACTIVATION=0 print_next_steps 1"], env=env, text=True, timeout=5)
    assert "http://localhost:13001" in summary and "http://localhost:18081" in summary
    launcher = (ROOT / "scanner.sh").read_text()
    functions = []
    for name in ("read_dotenv_value", "dotenv_port", "load_access_env", "format_url_host",
                 "probe_access_host", "ui_probe_url", "api_probe_url"):
        start = launcher.index(f"\n{name}() {{")
        functions.append(launcher[start:launcher.index("\n}", start) + 2])
    probes = subprocess.check_output(
        ["bash", "-ec", "\n".join(functions + ["load_access_env", "ui_probe_url", "api_probe_url"])],
        env=env, text=True, timeout=5)
    assert probes.splitlines() == ["http://127.0.0.1:13001", "http://127.0.0.1:18081"]


@pytest.mark.parametrize("port", ["000000", "00065536", "1${PAD}", "12oops", "${MISSING:-1234"])
def test_dotenv_port_rejects_invalid_expansions(tmp_path, port):
    env_file = tmp_path / ".env"
    env_file.write_text(f"PAD=0000001\nSHAKERSCAN_UI_PORT={port}\n")
    source = (ROOT / "scanner.sh").read_text()
    start = source.index("\ndotenv_port() {")
    helper = source[start:source.index("\n}", start) + 2]
    assert helper in (ROOT / "install/index.sh").read_text()
    assert not subprocess.check_output(
        ["sh", "-ec", helper + "\ndotenv_port .env SHAKERSCAN_UI_PORT"],
        cwd=tmp_path, env={"HOME": str(tmp_path)}, timeout=5)


def test_installer_terminal_view_boxes_and_install_vs_update_messages(tmp_path):
    import hashlib
    import re

    ansi = re.compile(r"\x1b\[[0-9;]*m")
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    manifest_sha = hashlib.sha256((ROOT / "install" / "MANIFEST.sha256").read_bytes()).hexdigest()
    assets = tmp_path / "assets" / f"v{version}"
    assets.mkdir(parents=True)
    (assets / "release-image-lock.env").write_text(
        f"SCANNER_IMAGE=shakerscan/shakerscan-scanner@sha256:{'1' * 64}\n"
        f"API_IMAGE=shakerscan/shakerscan-api@sha256:{'2' * 64}\n"
        f"UI_IMAGE=shakerscan/shakerscan-ui@sha256:{'3' * 64}\n"
        f"RUNTIME_MANIFEST_SHA256={manifest_sha}\n",
        encoding="utf-8",
    )

    home = tmp_path / "home"
    home.mkdir()
    env = {
        "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
        "HOME": str(home),
        "SHAKERSCAN_HOME": str(home / ".shakerscan"),
        "SHAKERSCAN_BIN_DIR": str(home / ".local" / "bin"),
        "SHAKERSCAN_RAW_BASE": f"file://{ROOT}",
        "SHAKERSCAN_RELEASE_ASSET_ROOT": f"file://{tmp_path / 'assets'}",
        "SHAKERSCAN_START": "0",
        "NO_COLOR": "1",
    }

    def _assert_aligned_boxes(text: str) -> list[str]:
        lines = [ansi.sub("", line) for line in text.splitlines()]
        titles: list[str] = []
        for idx, line in enumerate(lines):
            if line.startswith("╔"):
                box = lines[idx : idx + 3]
                assert len(box) == 3 and box[0].endswith("╗") and box[1].startswith("║") and box[1].endswith("║")
                assert box[2].startswith("╚") and box[2].endswith("╝")
                assert len(box[0]) == len(box[1]) == len(box[2]), f"Misaligned installer box: {box!r}"
                titles.append(box[1][1:-1].strip())
        return titles

    fresh = subprocess.run(
        ["sh", str(ROOT / "install" / "index.sh")],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert fresh.returncode == 0, fresh.stdout + fresh.stderr
    assert _assert_aligned_boxes(fresh.stdout) == ["ShakerScan - Open Source Edition", "ShakerScan Installed"]
    assert f"Installed ShakerScan v{version}" in fresh.stdout
    assert "ShakerScan is Ready" not in fresh.stdout
    assert "codex, claude, opencode, pi, omp, or agy" in fresh.stdout
    assert "Deep Hunt" not in fresh.stdout

    # Simulate an in-place upgrade from an older version.
    (home / ".shakerscan" / "VERSION").write_text("2.0.0\n", encoding="utf-8")
    updated = subprocess.run(
        ["sh", str(ROOT / "install" / "index.sh")],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert updated.returncode == 0, updated.stdout + updated.stderr
    assert _assert_aligned_boxes(updated.stdout) == ["ShakerScan - Open Source Edition", "ShakerScan Updated"]
    assert f"Updated ShakerScan to v{version} (was v2.0.0)" in updated.stdout
    assert "Deep Hunt" not in updated.stdout
