"""Validate the HACS layout and assemble a clean manual-install archive."""
import json
import re
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

root = Path("custom_components/bluetti")
manifest = json.loads((root / "manifest.json").read_text())
assert manifest["domain"] == root.name
assert re.fullmatch(r"1\.0\.6\.[1-9][0-9]*", manifest["version"])
assert json.loads(Path("hacs.json").read_text())["name"]
assert all(manifest[k] for k in ("name", "codeowners", "documentation", "issue_tracker"))
for req in ("paho-mqtt", "cryptography"):
    assert any(r.startswith(req) for r in manifest["requirements"])
for name in ("brand/icon.png", "iot_client.py", "number.py", "text.py", "entity_name.py",
             "sensor.py", "switch.py", "select.py", "config_flow.py", "__init__.py"):
    assert (root / name).is_file()
with ZipFile("bluetti.zip", "w", ZIP_DEFLATED) as archive:
    for path in sorted(root.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        assert not path.is_symlink() and path.suffix != ".orig"
        if path.suffix == ".py":
            compile(path.read_bytes(), str(path), "exec")
        elif path.suffix == ".json":
            json.loads(path.read_bytes())
        archive.write(path, path.relative_to(root))
with ZipFile("bluetti.zip") as archive:
    assert archive.testzip() is None
    assert json.loads(archive.read("manifest.json")) == manifest
    print(manifest["version"], len(archive.namelist()), "files verified")
