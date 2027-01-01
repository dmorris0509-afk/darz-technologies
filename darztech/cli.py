import argparse, json, platform
from . import __version__
from .agent.memory import MemoryStore
from .server import serve
from .store import Registry


def main():
    parser = argparse.ArgumentParser(prog="darztech", description="DAR-Z Technologies evidence and assurance workstation")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in [("init", "Initialize local evidence registry"),
                            ("capture-host", "Capture privacy-filtered Mac profile"),
                            ("verify", "Verify event chain and evidence files"),
                            ("summary", "Show registry status"),
                            ("doctor", "Check workstation runtime")]:
        sub.add_parser(name, help=help_text)
    web = sub.add_parser("serve", help="Start the loopback-only dashboard")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8767)
    memory = sub.add_parser("memory", help="Manage local agent memory")
    memory_sub = memory.add_subparsers(dest="memory_command", required=True)
    add = memory_sub.add_parser("add", help="Store a local memory note")
    add.add_argument("content")
    add.add_argument("--tag", action="append", default=[])
    add.add_argument("--classification", choices=["PRIVATE_LOCAL", "PUBLIC_DEMO"], default="PRIVATE_LOCAL")
    search = memory_sub.add_parser("search", help="Retrieve local memory notes by keyword overlap")
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()
    registry = Registry()
    if args.command == "serve":
        serve(args.host, args.port)
        return 0
    registry.initialize()
    if args.command == "init":
        print(json.dumps(registry.summary(), indent=2))
    elif args.command == "capture-host":
        r = registry.capture_host_profile()
        print(json.dumps({"asset_alias": r["profile"]["asset_alias"], "classification": "PRIVATE_LOCAL",
                          "evidence_digest": r["evidence"]["digest"], "event_hash": r["event"]["event_hash"]}, indent=2))
    elif args.command == "verify":
        result = registry.verify()
        print(json.dumps(result, indent=2))
        return 0 if result["overall"] == "PASS" else 2
    elif args.command == "summary":
        print(json.dumps(registry.summary(), indent=2))
    elif args.command == "doctor":
        print(json.dumps({"version": __version__, "python": platform.python_version(),
                          "registry_path": str(registry.db_path), "registry_exists": registry.db_path.exists(),
                          "verification": registry.verify()}, indent=2))
    elif args.command == "memory":
        store = MemoryStore(registry)
        if args.memory_command == "add":
            result = store.remember(args.content, args.tag, args.classification)
            print(json.dumps({key: value for key, value in result.items() if key != "content"}, indent=2))
        elif args.memory_command == "search":
            print(json.dumps(store.retrieve(args.query, args.limit), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
