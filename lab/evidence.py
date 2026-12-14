"""Move sanitized reports across the container boundary without host UID assumptions."""
import json
import re
import sys
from pathlib import Path


def metadata(values):
    return {key: value for key, value in values.items()
            if key in {"revision", "runtime_image", "bao_image", "db_image"}
            and isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9:@._-]{1,160}", value)}


def main():
    directory = Path("/evidence")
    if sys.argv[1:] == ["metadata"]:
        data = json.loads(sys.stdin.read(4097))
        (directory / "metadata.json").write_text(json.dumps(metadata(data)) + "\n")
    elif sys.argv[1:] == ["export"]:
        reports = sorted(path for path in directory.glob("*.json")
                         if re.fullmatch(r"\d{8}T\d{6}\.\d{6}Z\.json", path.name))
        if not reports:
            raise SystemExit("No report available")
        target = reports[-1]
        print(json.dumps({"filename": target.name, "report": json.loads(target.read_text())}))
    else:
        raise SystemExit("Usage: python -m lab.evidence metadata|export")


if __name__ == "__main__":
    main()
