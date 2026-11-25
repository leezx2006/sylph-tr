"""Select a host-configured WSL instance without shell interpolation."""
import os
import re
from collections.abc import Mapping


def distribution_name(environment: Mapping[str, str] | None = None) -> str:
    value = (os.environ if environment is None else environment).get(
        'SYLPH_TR_WSL_DISTRIBUTION', 'Ubuntu-24.04')
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', value):
        raise ValueError('SYLPH_TR_WSL_DISTRIBUTION must be a simple registered distribution name')
    return value
