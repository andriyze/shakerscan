"""Compare the local Compose API mounts to the Python modules in the running image.

The launcher streams this file to the container so it also works on older images.
"""
from pathlib import Path
import sys


def modules(root: Path, *, skip: tuple[str, ...] = ()):
    for path in root.iterdir():
        if path.name in skip or path.name == "__pycache__":
            continue
        if path.is_dir() and not path.is_symlink():
            yield from modules(path)
        elif path.suffix == ".py" and path.is_file():
            yield path


def differences(api: Path, app: Path) -> list[Path]:
    scanner = api.parent / "scanner"
    tools = scanner / "scanner_tools"
    if not (api / "api.py").is_file() or not (scanner / "findings.py").is_file() or not tools.is_dir():
        raise SystemExit("Missing or incomplete API or scanner source mount")

    # Docker copies scanner/*.py first, then overlays api/*.py and API packages.
    # The other image trees are independent of these modules.
    source = {Path(p.name): p for p in scanner.iterdir() if p.suffix == ".py" and p.is_file()}
    source.update((p.relative_to(scanner), p) for p in modules(tools))
    source.update((p.relative_to(api), p) for p in modules(api))
    other = ("_src", "wordlists", "payloads", "data", "skills")
    installed = {p.relative_to(app): p for p in modules(app, skip=other)}
    changed = source.keys() ^ installed.keys()
    for name in source.keys() & installed.keys():
        if source[name].read_bytes() != installed[name].read_bytes():
            changed.add(name)
    return sorted(changed)


if __name__ == "__main__":
    changes = differences(Path(sys.argv[1]), Path(sys.argv[2]))
    if changes:
        shown = ", ".join(map(str, changes[:5]))
        extra = f" (+{len(changes) - 5} more)" if len(changes) > 5 else ""
        print(f"drift:{shown}{extra}")
    else:
        print("match")
