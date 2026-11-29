"""PyInstaller entry: dispatch through the single CLI entry (cli.app)."""
from vulnshot.cli.app import main

if __name__ == "__main__":
    raise SystemExit(main())
