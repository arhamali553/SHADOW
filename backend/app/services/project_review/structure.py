"""Project structure exploration for uploaded archives.

Reads directory/file names only. Never reads file contents beyond
manifest metadata, never executes code.
"""

import os
from dataclasses import dataclass, field
from typing import Optional

EXCLUDED_DIRS = {
    "node_modules", ".venv", "venv", ".git", "__pycache__",
    ".pytest_cache", "build", "dist", "coverage", ".next", "out",
    ".nuxt", "target", "bin", "obj", "vendor",
}

MAX_TREE_DEPTH = 6
MAX_LISTED_FILES = 500


@dataclass
class TreeNode:
    name: str
    path: str
    type: str  # "file" or "directory"
    size: int = 0
    children: list["TreeNode"] = field(default_factory=list)


@dataclass
class StructureResult:
    root_name: str
    tree: Optional[TreeNode] = None
    file_count: int = 0
    directory_count: int = 0
    total_size: int = 0
    max_depth: int = 0
    top_level: list[str] = field(default_factory=list)
    excluded_dirs: list[str] = field(default_factory=list)


def _is_excluded(part: str) -> bool:
    return part in EXCLUDED_DIRS


def explore_structure(temp_dir: str, root_name: str) -> StructureResult:
    """Build a shallow tree representation of the extracted archive.

    Only file/directory names and sizes are collected. File contents are
    not read.
    """
    root = TreeNode(name=root_name, path="", type="directory")
    file_count = 0
    directory_count = 0
    total_size = 0
    max_depth = 0
    top_level: list[str] = []
    excluded_dirs: list[str] = []

    for dirpath, dirnames, filenames in os.walk(temp_dir):
        rel = os.path.relpath(dirpath, temp_dir)
        parts = [] if rel == "." else rel.split(os.sep)
        depth = len(parts)

        if depth > MAX_TREE_DEPTH:
            dirnames[:] = []
            continue

        # Filter excluded directories in-place so os.walk does not descend
        kept_dirs = []
        for d in dirnames:
            if _is_excluded(d):
                excluded_dirs.append(d)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        # Build/create node for this directory
        parent_node = _get_or_create_node(root, parts)

        directory_count += 1
        max_depth = max(max_depth, depth)

        if depth == 1:
            top_level.extend(d for d in kept_dirs if d not in top_level)
            top_level.extend(f for f in filenames if f not in top_level)

        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            try:
                fsize = os.path.getsize(fpath)
            except OSError:
                fsize = 0
            total_size += fsize
            file_count += 1
            if len(parent_node.children) < MAX_LISTED_FILES:
                parent_node.children.append(
                    TreeNode(name=fname, path=os.path.join(rel, fname) if rel else fname,
                             type="file", size=fsize)
                )

    return StructureResult(
        root_name=root_name,
        tree=root,
        file_count=file_count,
        directory_count=directory_count,
        total_size=total_size,
        max_depth=max_depth,
        top_level=top_level[:50],
        excluded_dirs=sorted(set(excluded_dirs)),
    )


def _get_or_create_node(root: TreeNode, parts: list[str]) -> TreeNode:
    node = root
    for part in parts:
        for child in node.children:
            if child.type == "directory" and child.name == part:
                node = child
                break
        else:
            new_node = TreeNode(name=part, path=os.sep.join(parts[: parts.index(part) + 1]),
                                type="directory")
            node.children.append(new_node)
            node = new_node
    return node


def tree_to_dict(node: TreeNode) -> dict:
    return {
        "name": node.name,
        "path": node.path,
        "type": node.type,
        "size": node.size,
        "children": [tree_to_dict(c) for c in node.children],
    }
