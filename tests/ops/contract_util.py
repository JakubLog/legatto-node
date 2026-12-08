"""Shared helpers for tests/ops: contract.yml values, the Kuma field expressions, host tool imports and age."""

from __future__ import annotations

import fcntl
import importlib.machinery
import importlib.util
import os
import re
import select
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path
from types import ModuleType

import yaml

# Ubuntu noble's apt age 1.1 (tests/ops/Dockerfile): an independent reader of the passphrase files.
APT_AGE = "/usr/bin/age"


def load_contract(repo: Path) -> dict:
    return yaml.safe_load((repo / "contract/contract.yml").read_text(encoding="utf-8"))


def service_list_expression(services: list[str]) -> str:
    alt = "|".join(re.escape(s) for s in services)
    return f"^(?:(?:{alt})(?:,(?:{alt}))*)?$"


def kuma_expressions(repo: Path) -> dict[str, str]:
    """Key -> expression the Kuma payload values must match.

    The expressions are those declared in legatto-health (KUMA_FIELDS); `ctbad`
    is rebuilt from contract.yml legatto_compose_services, so a service list in
    the tool that drifts from the contract fails the tests.
    """
    health = load_tool(repo / "sbin/legatto-health")
    result = dict(health.KUMA_FIELDS)
    result["ctbad"] = service_list_expression(load_contract(repo)["legatto_compose_services"])
    return result


def load_tool(path: Path) -> ModuleType:
    """Import a host tool (script without .py) as a module; its sibling modules (legatto_age) import as on run."""
    if str(path.parent) not in sys.path:
        sys.path.insert(0, str(path.parent))
    loader = importlib.machinery.SourceFileLoader(path.name.replace("-", "_"), str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def age_decrypt(age: str, archive: Path, passphrase: str, timeout: int = 300) -> tuple[int, bytes]:
    """`<age> -d FILE` with the passphrase typed into a private pty (independent of the tools' legatto_age)."""
    master, slave = os.openpty()
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen([age, "-d", str(archive)], stdin=subprocess.DEVNULL, stdout=out,
                                stderr=subprocess.DEVNULL, start_new_session=True, pass_fds=(slave,),
                                preexec_fn=lambda: fcntl.ioctl(slave, termios.TIOCSCTTY, 0))
        os.close(slave)
        prompt = b""
        deadline = time.monotonic() + timeout
        try:
            while b"passphrase" not in prompt.lower() and proc.poll() is None and time.monotonic() < deadline:
                if select.select([master], [], [], 0.5)[0]:
                    prompt += os.read(master, 4096)
            os.write(master, passphrase.encode() + b"\n")
            rc = proc.wait(timeout=max(1, deadline - time.monotonic()))
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
            rc = proc.wait()
        finally:
            os.close(master)
        out.seek(0)
        return rc, out.read()
