"""Real, version-pinned Lean compiler for isolated development proof builds.

Uses the same owned transport as the canonical checker. Compilation failures
remain nonzero results for negative controls; they are never certificates.
"""
from __future__ import annotations
import os
from pathlib import Path
import re

from sylph_tr.verification.lean_kernel_client import LeanKernelClient, LeanKernelError
from sylph_tr.verification.lean_transport import run_lean_command


class LeanDevelopmentTool:
    def __init__(self, *, lake_path=None):
        self.client = LeanKernelClient.discover(lake_path=lake_path, timeout_seconds=60)
        self.version_result, self.version_execution = run_lean_command(self.client, ['--version'])
        expected = (self.client.formal_root / 'lean-toolchain').read_text().strip().rsplit(':v', 1)[-1]
        match = re.search(r'Lean \(version ([^, )]+)', self.version_result.stdout)
        if self.version_result.returncode or not match or match[1] != expected:
            raise LeanKernelError('development Lean does not match fixed toolchain', status='version_mismatch')

    @property
    def path(self):
        return Path(self.client.lake_path)

    def run(self, arguments, *, search_path=None, timeout=60, cancelled=None):
        extra = {'LEAN_PATH': str(search_path)} if search_path is not None else {}
        arguments = list(map(str, arguments))
        sources = [Path(arg) for arg in arguments if arg.endswith('.lean')]
        if sources:
            arguments = ['-R', str(sources[-1].resolve().parent), *arguments]
        completed, execution = run_lean_command(self.client, arguments, timeout_seconds=timeout,
                                              extra_env=extra, cancelled=cancelled)
        completed.execution = execution
        return completed


_TOOLS = {}


def run_development_lean(command, *, env=None, timeout=60, **kwargs):
    """Test/CLI adapter preserving subprocess result and all original assertions."""
    path = str(command[0])
    tool = _TOOLS.get(path)
    if tool is None:
        tool = _TOOLS[path] = LeanDevelopmentTool(lake_path=path)
    return tool.run(command[1:], search_path=(env or os.environ).get('LEAN_PATH'), timeout=timeout)
