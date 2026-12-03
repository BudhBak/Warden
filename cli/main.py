"""Console script ``warden``: one entry point for the whole product."""

from __future__ import annotations

import sys

USAGE = """usage: warden <command> [options]

  up       run the API and the console locally (migrate, mint a token, open the console link)
  doctor   check prerequisites (Docker, images, Postgres, Node, .env keys) and say how to fix them
  verify   verify a certificate or a one-file bundle offline:
             warden verify [--require exact] [--trust-root F] [--transcript F] [--patch F] cert.json|bundle.json
  token    manage API tokens: warden token create --name NAME | list | revoke NAME

Exit codes (verify): 0 verified, 1 failed, 2 policy refused, 3 usage."""


def entry() -> None:
    args = sys.argv[1:]
    cmd, rest = (args[0], args[1:]) if args else ("", [])
    if cmd == "verify":
        from cli.verify import main as run
    elif cmd == "token":
        from cli.token import main as run
    elif cmd == "up":
        from cli.up import main as run
    elif cmd == "doctor":
        from cli.doctor import main as run
    elif cmd in ("-h", "--help", "help"):
        print(USAGE)
        raise SystemExit(0)
    else:
        print(USAGE, file=sys.stderr)
        raise SystemExit(3)
    raise SystemExit(run(rest))


if __name__ == "__main__":
    entry()
