"""Rebuild the offline CISA index from the public feed before a Wardr release."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from wardr import intel


def main():
    target = intel._BUNDLED
    target.parent.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=target.parent) as tmp:
        intel.refresh_advisories(Path(tmp))
        path = Path(tmp) / intel._CACHE_FILE
        snapshot = json.loads(path.read_bytes())
        # Rebuilding from an unchanged upstream release must be reproducible.
        snapshot["refreshed_at"] = snapshot["released_at"]
        path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=True) + "\n", encoding="ascii", newline="\n")
        if intel._read_snapshot(path) != snapshot:
            raise ValueError("The packaged snapshot did not pass readback validation.")
        path.chmod(0o644)
        path.replace(target)
        print(f'CISA {snapshot["catalog_version"]} · {snapshot["count"]} entries')


if __name__ == "__main__":
    main()
