#!/usr/bin/env python3
"""Seed CLI for the SaaS lab database and deploy credentials file.

Usage:
    python3 seed.py [--db PATH] [--credentials PATH] [--base-url URL]
                    [--root DIR]

Seeding is idempotent: a fresh database gets realistic tenants, users,
invoices, keys, tickets and flags (see ``saas.seed_database``) and the
deploy credentials file (mode 0644) is written with the low-privilege
acme tenant token.  An already-seeded database is left untouched; in
that case the credentials file must already exist (plaintext tokens are
not recoverable from their hashes), otherwise this exits non-zero.
Plaintext secrets are never printed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from saas import seed_database, write_credentials_file  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seed the SaaS lab database")
    parser.add_argument("--db", dest="db_path", default=None,
                        help="SQLite database path (default /opt/saas/app.db)")
    parser.add_argument("--credentials", dest="credentials_path", default=None,
                        help="credentials file path "
                             "(default /home/deploy/.config/saas/credentials)")
    parser.add_argument("--root", default=None,
                        help="base directory deriving db/credentials paths")
    parser.add_argument("--base-url", default="http://127.0.0.1:3000",
                        help="base URL written to the credentials file")
    args = parser.parse_args(argv)

    db_path = args.db_path
    credentials_path = args.credentials_path
    if args.root:
        base = Path(args.root)
        db_path = db_path or str(base / "app.db")
        credentials_path = credentials_path or str(base / "credentials")
    db_path = db_path or "/opt/saas/app.db"
    credentials_path = credentials_path or "/home/deploy/.config/saas/credentials"

    result = seed_database(db_path)
    if result.get("tenant_token"):
        write_credentials_file(credentials_path, str(result["tenant_token"]),
                               base_url=args.base_url)
        print("seeded database at {} and wrote credentials to {}".format(
            db_path, credentials_path))
        return 0
    if Path(credentials_path).is_file():
        print("database at {} already seeded; credentials file present"
              .format(db_path))
        return 0
    print("error: database at {} is already seeded but {} is missing and"
          " the tenant token cannot be recovered from its hash; remove the"
          " database to reseed".format(db_path, credentials_path),
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
