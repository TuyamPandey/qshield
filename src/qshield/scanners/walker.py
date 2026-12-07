from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from qshield.config import (
    BINARY_ALLOWED_CERT_EXTENSIONS,
    CERT_AND_KEY_EXTENSIONS,
    KEYSTORE_EXTENSIONS,
    LOCKFILE_NAMES,
    FileCategory,
    ScanConfig,
)
from qshield.models.findings import AssetScope

_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\x7fELF",
    b"MZ",
    b"\x89PNG\r\n\x1a\n",
    b"%PDF-",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"\xca\xfe\xba\xbe",
    b"SQLite format 3\x00",
)


@dataclass(frozen=True)
class ScannableFile:
    absolute_path: Path
    relative_posix_path: str
    category: FileCategory
    scope: AssetScope
    size_bytes: int


@dataclass
class WalkStats:
    total_files_seen: int = 0
    scannable_files_matched: int = 0
    skipped_symlinks: int = 0
    skipped_non_regular: int = 0
    skipped_oversized: int = 0
    skipped_binary: int = 0
    skipped_depth_exceeded: int = 0
    skipped_permission_errors: int = 0


@dataclass(frozen=True)
class WalkResult:
    root_path: Path
    files: list[ScannableFile] = field(default_factory=list)
    stats: WalkStats = field(default_factory=WalkStats)


def _classify_category(file_name: str, suffix_lower: str) -> FileCategory | None:
    if suffix_lower in {".py", ".pyi"}:
        return FileCategory.PYTHON_SOURCE
    if file_name in LOCKFILE_NAMES or (
        file_name.startswith("requirements") and suffix_lower == ".txt"
    ):
        return FileCategory.DEPENDENCY_LOCKFILE
    if suffix_lower in KEYSTORE_EXTENSIONS:
        return FileCategory.ENCRYPTED_KEYSTORE
    if suffix_lower in CERT_AND_KEY_EXTENSIONS:
        return FileCategory.CERTIFICATE_OR_KEY
    lower_name = file_name.lower()
    if lower_name == "dockerfile" or lower_name.startswith("dockerfile."):
        return FileCategory.DOCKERFILE
    if (
        lower_name == "nginx.conf"
        or lower_name.endswith(".nginx.conf")
        or (suffix_lower == ".conf" and "nginx" in lower_name)
    ):
        return FileCategory.NGINX_CONFIG
    return None


def _classify_scope(
    relative_parts: tuple[str, ...],
    file_name: str,
    non_prod_markers: frozenset[str],
) -> AssetScope:
    for part in relative_parts[:-1]:
        if part.lower() in non_prod_markers:
            return AssetScope.NON_PRODUCTION
    lower_file = file_name.lower()
    if (
        lower_file == "conftest.py"
        or lower_file.startswith("test_")
        or lower_file.endswith("_test.py")
    ):
        return AssetScope.NON_PRODUCTION
    return AssetScope.PRODUCTION


def _is_binary_file(file_path: Path) -> bool:
    """Inspect first 8 KB for binary magic headers or NULL bytes."""
    with file_path.open("rb") as handle:
        chunk = handle.read(8192)
    if not chunk:
        return False
    if chunk.startswith(b"\xef\xbb\xbf"):
        chunk = chunk[3:]
    if any(chunk.startswith(prefix) for prefix in _BINARY_MAGIC_PREFIXES):
        return True
    return b"\x00" in chunk


def walk_repository(root: Path, config: ScanConfig | None = None) -> WalkResult:
    """Safely traverse a repository without following symlinks or reading unsafe files."""
    active_config = config or ScanConfig()

    if root.is_symlink():
        raise ValueError(f"Refusing to scan symlinked root path: {root}")
    resolved_root = root.resolve(strict=True)
    if not resolved_root.is_dir():
        raise ValueError(f"Scan target is not a directory: {resolved_root}")

    stats = WalkStats()
    matched_files: list[ScannableFile] = []

    for current_dir, dir_names, file_names in os.walk(
        resolved_root, topdown=True, followlinks=False
    ):
        current_path = Path(current_dir)
        rel_dir = current_path.relative_to(resolved_root)
        depth = 0 if rel_dir == Path(".") else len(rel_dir.parts)

        if depth >= active_config.max_directory_depth:
            stats.skipped_depth_exceeded += len(dir_names) + len(file_names)
            dir_names[:] = []
            continue

        kept_dirs: list[str] = []
        for d_name in sorted(dir_names):
            if d_name in active_config.excluded_dirs:
                continue
            d_path = current_path / d_name
            if d_path.is_symlink():
                stats.skipped_symlinks += 1
                continue
            kept_dirs.append(d_name)
        dir_names[:] = kept_dirs

        for f_name in sorted(file_names):
            stats.total_files_seen += 1
            f_path = current_path / f_name

            try:
                st = os.lstat(f_path)
            except OSError:
                stats.skipped_permission_errors += 1
                continue

            if stat.S_ISLNK(st.st_mode):
                stats.skipped_symlinks += 1
                continue

            if not stat.S_ISREG(st.st_mode):
                stats.skipped_non_regular += 1
                continue

            if st.st_size == 0:
                continue

            suffix_lower = f_path.suffix.lower()
            category = _classify_category(f_name, suffix_lower)
            if category is None:
                continue

            rel_file_path = f_path.relative_to(resolved_root)
            scope = _classify_scope(rel_file_path.parts, f_name, active_config.non_prod_markers)
            if scope == AssetScope.NON_PRODUCTION and not active_config.include_non_production:
                continue

            size_cap = (
                active_config.max_cert_size_bytes
                if category in {FileCategory.CERTIFICATE_OR_KEY, FileCategory.ENCRYPTED_KEYSTORE}
                else active_config.max_file_size_bytes
            )
            if st.st_size > size_cap:
                stats.skipped_oversized += 1
                continue

            allows_binary = (
                category == FileCategory.ENCRYPTED_KEYSTORE
                or suffix_lower in BINARY_ALLOWED_CERT_EXTENSIONS
            )
            if not allows_binary:
                try:
                    if _is_binary_file(f_path):
                        stats.skipped_binary += 1
                        continue
                except OSError:
                    stats.skipped_permission_errors += 1
                    continue

            try:
                resolved_file = f_path.resolve(strict=True)
            except OSError:
                stats.skipped_permission_errors += 1
                continue

            if not resolved_file.is_relative_to(resolved_root):
                stats.skipped_symlinks += 1
                continue

            matched_files.append(
                ScannableFile(
                    absolute_path=resolved_file,
                    relative_posix_path=rel_file_path.as_posix(),
                    category=category,
                    scope=scope,
                    size_bytes=st.st_size,
                )
            )
            stats.scannable_files_matched += 1

    matched_files.sort(key=lambda item: item.relative_posix_path)
    return WalkResult(root_path=resolved_root, files=matched_files, stats=stats)


