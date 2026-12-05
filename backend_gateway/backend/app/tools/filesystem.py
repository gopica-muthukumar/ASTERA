"""Sandboxed demonstration filesystem adapter (approved read-only documents only)."""

import os
from pathlib import Path
from typing import Any

from backend.app.config import get_settings
from backend.app.utils.security import resolve_safe_workspace_path


class FileSystemTool:
    """Controlled filesystem adapter permitting only approved demo workspace reads."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root = workspace_root or get_settings().workspace_root

    def execute(self, operation: str, resource: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute validated read/list inside approved/ subdirectory."""
        if operation not in {"read", "list"}:
            raise PermissionError(f"Filesystem adapter blocks non-read operation '{operation}'.")

        is_safe, resolved, reason = resolve_safe_workspace_path(resource, self.workspace_root)
        if not is_safe or resolved is None:
            raise PermissionError(reason)

        approved_root = Path(os.path.realpath(self.workspace_root / "approved"))
        try:
            resolved.relative_to(approved_root)
        except ValueError as exc:
            raise PermissionError("Filesystem adapter permits access only under approved/.") from exc

        if operation == "list":
            if not resolved.exists() or not resolved.is_dir():
                raise FileNotFoundError(f"Approved directory '{resource}' not found.")
            entries = sorted(p.name for p in resolved.iterdir())
            return {
                "resource": resource,
                "entries": entries,
                "count": len(entries),
            }

        if not resolved.exists() or not resolved.is_file():
            raise FileNotFoundError(f"Approved document '{resource}' not found.")

        encoding = str(arguments.get("encoding") or "utf-8")
        max_bytes = int(arguments.get("max_bytes") or 65536)
        raw_bytes = resolved.read_bytes()[:max_bytes]
        content = raw_bytes.decode(encoding, errors="replace")
        return {
            "resource": resource,
            "bytes_read": len(raw_bytes),
            "content": content,
        }

