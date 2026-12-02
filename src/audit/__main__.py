"""Allow execution using python -m audit."""

from audit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())