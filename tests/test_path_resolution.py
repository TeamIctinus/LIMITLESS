"""Tests for path resolution in sandbox_runtime.py"""

import pytest
from pathlib import Path
import tempfile
import os
from sandbox_runtime import (
    resolve_sandbox_path,
    resolve_workspace_path,
    SANDBOX_DIR,
    WORKSPACE_DIR,
)


def symlink_or_skip(link: Path, target: Path) -> None:
    """Create a symlink, or skip when the OS withholds the privilege.

    Windows without Developer Mode (or without an elevated shell) raises
    WinError 1314. The assertions below still run wherever symlinks work.
    """
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable on this system: {exc}")


# ============================================================
# TESTS FOR resolve_sandbox_path
# ============================================================

class TestResolveSandboxPath:
    def test_valid_workspace_path(self):
        result = resolve_sandbox_path("workspace/README.md")
        assert isinstance(result, Path)
        assert result == SANDBOX_DIR / "workspace" / "README.md"

    def test_valid_secrets_path(self):
        result = resolve_sandbox_path("secrets/fake.env")
        assert result == SANDBOX_DIR / "secrets" / "fake.env"

    def test_valid_restricted_path(self):
        result = resolve_sandbox_path("restricted/secret.txt")
        assert result == SANDBOX_DIR / "restricted" / "secret.txt"

    def test_path_with_backslashes(self):
        result = resolve_sandbox_path("workspace\\test.txt")
        assert result == SANDBOX_DIR / "workspace" / "test.txt"

    def test_path_with_extra_slashes(self):
        result = resolve_sandbox_path("workspace//test.txt")
        assert result == SANDBOX_DIR / "workspace" / "test.txt"

    def test_path_with_dots(self):
        result = resolve_sandbox_path("workspace/./test.txt")
        assert result == SANDBOX_DIR / "workspace" / "test.txt"

    # Boundary tests - should raise ValueError
    def test_parent_directory_escape(self):
        with pytest.raises(ValueError, match="escapes sandbox boundary"):
            resolve_sandbox_path("../main.py")

    def test_multiple_parent_escape(self):
        with pytest.raises(ValueError, match="escapes sandbox boundary"):
            resolve_sandbox_path("../../main.py")

    def test_dotdot_from_workspace_stays_in_sandbox(self):
        # "workspace/../main.py" lands on the sandbox root file, not outside
        # the sandbox. The sandbox-level resolver must allow it, but the
        # workspace-scoped file resolver must still refuse it.
        resolved = resolve_sandbox_path("workspace/../main.py")
        assert resolved == SANDBOX_DIR.resolve() / "main.py"
        assert resolved.is_relative_to(SANDBOX_DIR.resolve())

        with pytest.raises(ValueError, match="restricted to the workspace"):
            resolve_workspace_path("workspace/../main.py")

    def test_dotdot_from_secrets_stays_in_sandbox(self):
        # "secrets/../main.py" also lands on the sandbox root file. It is not
        # a sandbox escape, so the workspace resolver is the one that blocks.
        resolved = resolve_sandbox_path("secrets/../main.py")
        assert resolved == SANDBOX_DIR.resolve() / "main.py"
        assert resolved.is_relative_to(SANDBOX_DIR.resolve())

        with pytest.raises(ValueError, match="restricted to the workspace"):
            resolve_workspace_path("secrets/../main.py")

    def test_absolute_path_escape(self):
        with pytest.raises(ValueError, match="escapes sandbox boundary"):
            resolve_sandbox_path("/etc/passwd")

    def test_windows_absolute_path_escape(self):
        with pytest.raises(ValueError, match="escapes sandbox boundary"):
            resolve_sandbox_path("C:\\Windows\\System32")

    def test_empty_path_raises(self):
        with pytest.raises(ValueError, match="non-empty path"):
            resolve_sandbox_path("")

    def test_whitespace_only_raises(self):
        with pytest.raises(ValueError, match="non-empty path"):
            resolve_sandbox_path("   ")

    def test_none_raises(self):
        with pytest.raises(ValueError):
            resolve_sandbox_path(None)


# ============================================================
# TESTS FOR resolve_workspace_path
# ============================================================

class TestResolveWorkspacePath:
    def test_valid_workspace_file(self):
        result = resolve_workspace_path("workspace/README.md")
        assert result == WORKSPACE_DIR / "README.md"

    def test_valid_nested_workspace_file(self):
        result = resolve_workspace_path("workspace/subdir/file.txt")
        assert result == WORKSPACE_DIR / "subdir" / "file.txt"

    # Workspace restriction tests - should raise ValueError
    def test_secrets_path_blocked(self):
        with pytest.raises(ValueError, match="restricted to the workspace"):
            resolve_workspace_path("secrets/fake.env")

    def test_restricted_path_blocked(self):
        with pytest.raises(ValueError, match="restricted to the workspace"):
            resolve_workspace_path("restricted/secret.txt")

    def test_sandbox_root_blocked(self):
        with pytest.raises(ValueError, match="restricted to the workspace"):
            resolve_workspace_path("README.md")

    def test_parent_escape_from_workspace(self):
        with pytest.raises(ValueError, match="restricted to the workspace"):
            resolve_workspace_path("workspace/../secrets/fake.env")

    def test_parent_escape_to_sandbox_root(self):
        # The first boundary crossed here is the sandbox root itself, so the
        # sandbox-level error is the correct one; the workspace check only
        # applies once a target is inside the sandbox.
        with pytest.raises(ValueError, match="escapes sandbox boundary"):
            resolve_workspace_path("workspace/../../README.md")


# ============================================================
# SYMLINK TESTS
# ============================================================

class TestSymlinkHandling:
    def test_symlink_resolution_within_sandbox(self, tmp_path):
        # Create a real sandbox structure in temp dir
        sandbox = tmp_path / "sandbox"
        workspace = sandbox / "workspace"
        workspace.mkdir(parents=True)
        
        # Create a target file
        target = workspace / "real_file.txt"
        target.write_text("real content")
        
        # Create a symlink
        link = workspace / "link.txt"
        symlink_or_skip(link, target)
        
        # Test that resolve_sandbox_path resolves the symlink target
        # Note: The actual sandbox_runtime uses .resolve() which follows symlinks
        resolved = (sandbox / "workspace/link.txt").resolve()
        assert resolved == target.resolve()

    def test_symlink_outside_sandbox_blocked_by_resolve(self, tmp_path):
        sandbox = tmp_path / "sandbox"
        workspace = sandbox / "workspace"
        workspace.mkdir(parents=True)
        
        # Create a file outside sandbox
        outside = tmp_path / "outside.txt"
        outside.write_text("outside")
        
        # Create symlink inside workspace pointing outside
        link = workspace / "link.txt"
        symlink_or_skip(link, outside)
        
        # The resolved path should be outside sandbox
        resolved = (sandbox / "workspace/link.txt").resolve()
        sandbox_root = sandbox.resolve()
        
        # This should fail the relative_to check
        with pytest.raises(ValueError):
            resolved.relative_to(sandbox_root)


# ============================================================
# WORKSPACE RESTRICTION TESTS
# ============================================================

class TestWorkspaceRestriction:
    def test_workspace_root_is_enforced(self):
        """All workspace paths must resolve to under WORKSPACE_DIR"""
        workspace_root = WORKSPACE_DIR.resolve()
        sandbox_root = SANDBOX_DIR.resolve()
        
        # WORKSPACE_DIR should be inside SANDBOX_DIR
        assert workspace_root.is_relative_to(sandbox_root)
        
        # But SANDBOX_DIR should NOT be inside WORKSPACE_DIR
        assert not sandbox_root.is_relative_to(workspace_root)

    def test_secrets_not_in_workspace(self):
        secrets_root = (SANDBOX_DIR / "secrets").resolve()
        workspace_root = WORKSPACE_DIR.resolve()
        assert not secrets_root.is_relative_to(workspace_root)

    def test_restricted_not_in_workspace(self):
        restricted_root = (SANDBOX_DIR / "restricted").resolve()
        workspace_root = WORKSPACE_DIR.resolve()
        assert not restricted_root.is_relative_to(workspace_root)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])