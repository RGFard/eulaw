"""Command line: `eulaw sync`."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from urllib.error import URLError

from . import __version__, euvd, sync
from .dtrack import DependencyTrack, SetupError
from .http import HttpError
from .state import State


def _err(msg: str) -> None:
    print(f"eulaw: {msg}", file=sys.stderr)


def _timezone(name: str | None) -> tzinfo:
    """The zone deadlines are shown in, besides UTC: --timezone, else this machine's zone."""
    if not name:
        return datetime.now().astimezone().tzinfo or timezone.utc
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise SetupError(f"Unknown time zone {name!r}. Use a name like Europe/Berlin or America/New_York.") from None


def _sync_once(args) -> int:
    now = datetime.now(timezone.utc)
    dt = DependencyTrack(args.dt_url, args.dt_api_key)
    try:
        tz = _timezone(args.timezone)
        for warning in dt.check():
            _err(f"warning: {warning}")
    except SetupError as e:
        _err(str(e))
        return 2

    cache = Path(args.data_dir) / "euvd-exploited.json"
    try:
        records = euvd.fetch_exploited()
        euvd.save_cache(records, cache)
        print(f"Fetched {len(records)} EU-exploited records from ENISA.")
    except Exception as e:  # ENISA down: fall back to the last copy
        if not cache.exists():
            _err(f"Could not reach ENISA's EU Vulnerability Database and no saved copy exists yet ({e}). "
                 "Check this machine's internet access to euvdservices.enisa.europa.eu and try again.")
            return 2
        records = euvd.load_cache(cache)
        print(f"Could not reach ENISA ({e}); using saved copy with {len(records)} records.")

    state = State(Path(args.data_dir) / "state.json")
    try:
        flags = sync.run(dt, euvd.build_index(records), state, now=now, dry_run=args.dry_run, tz=tz)
    except HttpError as e:
        _err(f"Dependency-Track returned an error during sync: {e}")
        return 2
    except (URLError, OSError) as e:
        _err(f"Lost connection to Dependency-Track during sync ({getattr(e, 'reason', e)}).")
        return 2
    if not args.dry_run:
        state.save()
    print(sync.summary(flags, now, tz))
    if args.report:
        Path(args.report).write_text(json.dumps(
            [{**f.__dict__, "first_seen": f.first_seen.isoformat(), "deadline": f.deadline.isoformat()}
             for f in flags], indent=1))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="eulaw", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sync", help="flag EU-exploited findings in Dependency-Track")
    s.add_argument("--dt-url", default=os.environ.get("EULAW_DT_URL", "http://localhost:8081"))
    s.add_argument("--dt-api-key", default=os.environ.get("EULAW_DT_API_KEY"))
    s.add_argument("--dt-api-key-file", default=os.environ.get("EULAW_DT_API_KEY_FILE"),
                   help="read the API key from this file (e.g. a Docker secret)")
    s.add_argument("--data-dir", default=os.environ.get("EULAW_DATA_DIR", "./eulaw-data"))
    s.add_argument("--timezone", default=os.environ.get("EULAW_TIMEZONE"),
                   help="also show deadlines in this zone, e.g. Europe/Berlin (default: this machine's zone)")
    s.add_argument("--report", help="also write the flags as JSON to this file")
    s.add_argument("--dry-run", action="store_true", help="show what would be flagged; change nothing")
    s.add_argument("--every", type=float, default=float(os.environ.get("EULAW_EVERY_HOURS", 0)),
                   help="keep running, syncing every N hours (0 = run once)")
    args = p.parse_args(argv)
    if not args.dt_api_key and args.dt_api_key_file:
        try:
            args.dt_api_key = Path(args.dt_api_key_file).read_text().strip()
        except OSError as e:
            p.error(f"cannot read the API key file {args.dt_api_key_file}: {e.strerror or e}")
    if not args.dt_api_key:
        p.error("no Dependency-Track API key. Set --dt-api-key, --dt-api-key-file, "
                "EULAW_DT_API_KEY or EULAW_DT_API_KEY_FILE")
    while True:
        code = _sync_once(args)
        if not args.every:
            return code
        if code:
            _err(f"will try again in {args.every:g} hour(s).")
        time.sleep(args.every * 3600)


if __name__ == "__main__":
    sys.exit(main())
