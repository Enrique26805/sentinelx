"""Command line for the backend.

From the project folder:
  uv run --locked python -m sentinelx.backend migrate     # create or upgrade tables
  uv run --locked python -m sentinelx.backend serve       # start the API on :8000
  uv run --locked python -m sentinelx.backend openapi     # rewrite docs/api/openapi.json
  uv run --locked python -m sentinelx.backend create-key --name enrique --role admin
"""

import argparse
import json
import sys

from sentinelx.backend.config import PROJECT_ROOT, get_settings

OPENAPI_FILE = PROJECT_ROOT / "docs" / "api" / "openapi.json"


def openapi_document() -> str:
    from sentinelx.backend.app import create_app
    from sentinelx.backend.config import Settings

    # The schema does not depend on the database, so use an in-memory one.
    app = create_app(Settings(database_url="sqlite://", siem_dir=PROJECT_ROOT, cors_origins=()))
    return json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sentinelx.backend")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("migrate", help="apply database migrations")
    serve = sub.add_parser("serve", help="run the API with uvicorn")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--reload", action="store_true")
    sub.add_parser("openapi", help="write the OpenAPI contract to docs/api/openapi.json")
    key = sub.add_parser("create-key", help="create an API key and print it once")
    key.add_argument("--name", required=True)
    key.add_argument("--role", choices=("viewer", "analyst", "admin"), default="analyst")
    args = parser.parse_args(argv)

    if args.command == "migrate":
        from sentinelx.backend.migrate import upgrade

        upgrade(get_settings().database_url)
        print("Database is up to date.")
        return 0
    if args.command == "serve":
        import uvicorn

        uvicorn.run(
            "sentinelx.backend.app:create_app",
            factory=True,
            host=args.host,
            port=args.port,
            reload=args.reload,
        )
        return 0
    if args.command == "create-key":
        from sentinelx.backend.auth import create_api_key
        from sentinelx.backend.db import make_engine, make_session_factory

        engine = make_engine(get_settings().database_url)
        with make_session_factory(engine)() as session:
            row, secret = create_api_key(session, args.name, args.role)
        engine.dispose()
        print(
            f"Created {row.role} key {row.id} for {row.name}. Store it now; it is not shown again:"
        )
        print(secret)
        return 0
    if args.command == "openapi":
        OPENAPI_FILE.parent.mkdir(parents=True, exist_ok=True)
        OPENAPI_FILE.write_text(openapi_document(), encoding="utf-8")
        print(f"Wrote {OPENAPI_FILE}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
