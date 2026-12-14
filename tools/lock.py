"""Resolve exact PyPI wheels and hashes in the same Linux/Python image used at runtime."""
import json
import subprocess
from pathlib import Path

subprocess.run([
    "python", "-m", "pip", "install", "--dry-run", "--ignore-installed",
    "--only-binary=:all:", "--report", "/tmp/dependencies.json", "-r", "requirements.in",
], check=True)
report = json.loads(Path("/tmp/dependencies.json").read_text())
lines = ["# Linux wheels; regenerate with the pinned Docker base and tools/lock.py."]
for item in sorted(report["install"], key=lambda item: item["metadata"]["name"].lower()):
    meta = item["metadata"]
    digest = item["download_info"]["archive_info"]["hashes"]["sha256"]
    lines.append(f"{meta['name']}=={meta['version']} --hash=sha256:{digest}")
Path("requirements.lock").write_text("\n".join(lines) + "\n")
