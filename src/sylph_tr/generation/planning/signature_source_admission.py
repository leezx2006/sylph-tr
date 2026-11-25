"""Compatibility alias; implementation and shared state live at sylph_tr.requirements.signature_source_admission."""
from importlib import import_module as _import_module
import sys as _sys

_sys.modules[__name__] = _import_module("sylph_tr.requirements.signature_source_admission")
