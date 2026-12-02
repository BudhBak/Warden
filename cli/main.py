"""Console script ``warden``: ``warden verify ...`` and ``warden token ...``."""

from __future__ import annotations

import sys

USAGE = ("usage:\n"
         "  warden verify [--require exact] [--trust-root F] [--transcript F] [--patch F] cert.json|bundle.json\n"
         "  warden token create --name NAME | list | revoke NAME")


def entry() -> None:
    args = sys.argv[1:]
    if args and args[0] == "verify":
        from cli.verify import main as verify_main

        raise SystemExit(verify_main(args[1:]))
    if args and args[0] == "token":
        from cli.token import main as token_main

        raise SystemExit(token_main(args[1:]))
    print(USAGE, file=sys.stderr)
    raise SystemExit(3)


if __name__ == "__main__":
    entry()
