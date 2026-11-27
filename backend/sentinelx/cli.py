import argparse
import json
import os
import getpass
from pathlib import Path
from .store import Store
from .lab import run_lab, regression
from .models import Rule
from .runtime import secret


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["lab", "extended-lab", "benchmark", "verify", "regression", "checkpoint", "create-admin", "migrate", "bind-subject"])
    parser.add_argument("--database", default=secret("DATABASE_URL") or "sqlite:///sentinelx.db")
    parser.add_argument("--checkpoint", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--username")
    parser.add_argument("--issuer")
    parser.add_argument("--subject")
    args = parser.parse_args()
    if os.environ.get('SX_ENV')=='production' and args.command in {'lab','extended-lab'}:
        parser.error('Simulation ingestion is disabled in production; use a separate lab deployment')
    if args.command == "bind-subject":
        from .identity import bind_subject
        from .runtime import bind_tenant
        tenant=os.environ.get('SX_TENANT_ID','')
        if not all((args.username,args.issuer,args.subject,tenant)):
            parser.error('Binding requires --username, --issuer, --subject and SX_TENANT_ID')
        store=Store(args.database);bind_tenant(store,tenant)
        bind_subject(store,args.username,args.issuer,args.subject,tenant)
        result={'username':args.username,'bound':True}
    elif args.command == "create-admin":
        from .authentication import Credentials, create_account
        if not args.username:
            parser.error("--username is required")
        password = getpass.getpass("New administrator password (12+ characters): ")
        if password != getpass.getpass("Confirm password: "):
            parser.error("Passwords differ")
        create_account(Store(args.database), Credentials(username=args.username, password=password), "admin", "local-cli")
        result = {"username": args.username, "created": True}
    elif args.command == "benchmark":
        from .validation import benchmark
        result = benchmark()
    elif args.command == "regression":
        result = regression(Rule(version="1.1.0", threshold=7, window_seconds=60))
    else:
        store = Store(args.database)
        if args.command == "extended-lab":
            from .validation import run_extended
            result = run_extended(store, "local-cli")
        elif args.command == "checkpoint":
            from .checkpoints import sign_checkpoint
            verification = store.verify()
            if not verification["valid"]:
                raise SystemExit("Cannot anchor invalid evidence")
            result = sign_checkpoint(verification["checkpoint"], secret("SX_CHECKPOINT_KEY"))
        elif args.command == "migrate":
            from .migrations import CURRENT_REVISION
            result = {"schema_revision": CURRENT_REVISION}
        else:
            checkpoint = json.loads(args.checkpoint.read_text()) if args.checkpoint else None
            if checkpoint and "signature" in checkpoint:
                from .checkpoints import verify_checkpoint
                checkpoint = verify_checkpoint(checkpoint, secret("SX_CHECKPOINT_KEY"))
            result = run_lab(store, "local-cli") if args.command == "lab" else store.verify(checkpoint)
    encoded = json.dumps(result, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    else:
        print(encoded)
    if args.command == "verify" and not result["valid"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
