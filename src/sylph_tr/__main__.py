"""Allow ``python -m sylph_tr`` to invoke the project CLI."""

from .cli import main


if __name__ == "__main__":
    raise SystemExit(main())
