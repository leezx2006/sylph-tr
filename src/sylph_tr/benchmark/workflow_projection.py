"""Compatibility alias; implementation and state live at sylph_tr.acceptance.workflow_projection."""
from importlib import import_module as _import_module
import sys as _sys

_sys.modules[__name__] = _import_module("sylph_tr.acceptance.workflow_projection")
