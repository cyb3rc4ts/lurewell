"""Static guard: sensor code must not gain execution or outbound-network APIs."""

import ast
from pathlib import Path

import lurewell

FORBIDDEN_MODULES = {"subprocess", "pty", "socket", "ctypes", "pickle", "urllib.request"}
FORBIDDEN_NAMES = {
    "eval",
    "exec",
    "system",
    "popen",
    "open_connection",
    "create_connection",
    "connect",
    "create_subprocess_exec",
    "create_subprocess_shell",
}


def test_sensor_has_no_execution_or_outbound_calls():
    root = Path(lurewell.__file__).parent
    exposed = [*root.glob("core/*.py"), *root.glob("emulators/*.py"), root / "sensor.py"]
    for path in exposed:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                assert not {a.name for a in node.names} & FORBIDDEN_MODULES, path
            elif isinstance(node, ast.ImportFrom):
                assert node.module not in FORBIDDEN_MODULES, path
                # The exposed process must not depend on trusted-side code.
                assert not {"db", "web", "ingest"} & set((node.module or "").split(".")), path
            elif isinstance(node, ast.Call):
                func = node.func
                name = getattr(func, "attr", getattr(func, "id", None))
                assert name not in FORBIDDEN_NAMES, f"{path}:{node.lineno} {name}"
