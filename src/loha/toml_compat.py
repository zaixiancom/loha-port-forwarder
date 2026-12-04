import tomllib
from typing import Any, Dict


def load_toml_bytes(data: bytes) -> Dict[str, Any]:
    return tomllib.loads(data.decode("utf-8"))
