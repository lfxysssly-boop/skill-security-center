"""Allow ``python -m ssc`` to work as CLI entry point."""

from ssc.cli import main

raise SystemExit(main())
