"""Install the pinned age of versions.yml (legatto_host_binaries.age) into the tests/ops image.

Same source and checks as the base role (infra ansible/roles/base/tasks/age.yml):
url, size and sha256 from versions.yml; members[0] -> contract legatto_paths.age,
members[1] -> legatto_paths.age_keygen. Usage: fetch_age.py CONTRACT_DIR
"""

from __future__ import annotations

import hashlib
import io
import os
import sys
import tarfile
import urllib.request

import yaml


def main(contract_dir: str) -> int:
    with open(os.path.join(contract_dir, "versions.yml"), encoding="utf-8") as fh:
        pin = yaml.safe_load(fh)["legatto_host_binaries"]["age"]
    with open(os.path.join(contract_dir, "contract.yml"), encoding="utf-8") as fh:
        paths = yaml.safe_load(fh)["legatto_paths"]
    with urllib.request.urlopen(pin["url"], timeout=120) as resp:
        data = resp.read()
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != pin["size"] or digest != pin["sha256"]:
        print(f"fetch_age: {pin['url']}: {len(data)} bytes sha256 {digest}, versions.yml pins "
              f"{pin['size']} bytes {pin['sha256']}", file=sys.stderr)
        return 1
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for name, dest in zip(pin["members"], (paths["age"], paths["age_keygen"])):
            member = tar.getmember(name)
            source = tar.extractfile(member)
            if not member.isreg() or source is None:
                print(f"fetch_age: {name} is not a regular file", file=sys.stderr)
                return 1
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as out:
                out.write(source.read())
            os.chmod(dest, 0o755)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
