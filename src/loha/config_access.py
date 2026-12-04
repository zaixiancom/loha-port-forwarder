from pathlib import Path
from collections import OrderedDict
from typing import List, Mapping, Optional, Tuple

from .config import normalize_mapping, parse_canonical_text
from .models import CanonicalConfig, LocalizedMessage
from .runtime_binding import (
    sync_toggle_shortcut_state,
    sync_runtime_binding_state,
)
from .secure_fs import utf8_text
from .system import SystemAdapter


def parse_management_config_text(text: str) -> OrderedDict[str, str]:
    return parse_canonical_text(text)


def normalize_management_state(
    state: Mapping[str, str],
    adapter: SystemAdapter,
    *,
    local_check: Optional[bool],
) -> Tuple[CanonicalConfig, Tuple[LocalizedMessage, ...]]:
    notices: List[LocalizedMessage] = []
    updated = sync_toggle_shortcut_state(state)
    updated, materialize_notices = sync_runtime_binding_state(
        updated, adapter, local_check=local_check, only_if_shortcuts=True
    )
    notices.extend(materialize_notices)
    return normalize_mapping(updated, materialize_defaults=True), tuple(notices)


def load_management_config(
    path: Path,
    adapter: SystemAdapter,
    *,
    local_check: Optional[bool],
) -> Tuple[CanonicalConfig, Tuple[LocalizedMessage, ...]]:
    raw_state = parse_management_config_text(utf8_text(path, path.read_bytes()))
    return normalize_management_state(raw_state, adapter, local_check=local_check)
