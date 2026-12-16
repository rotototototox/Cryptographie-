"""Interface en ligne de commande du coffre-fort.

Exemples :
    python -m vault init --name alice
    python -m vault create-identity --name bob --out bob.card.json
    python -m vault add-member --as alice --card bob.card.json
    python -m vault add --as alice rapport.txt
    python -m vault list --as bob
    python -m vault read --as bob rapport.txt --out copie.txt
    python -m vault revoke --as alice bob
    python -m vault verify-log --as alice

Le mot de passe est demandé de façon masquée (getpass). Pour les scripts de
démonstration uniquement, il peut être fourni par la variable d'environnement
VAULT_PASSWORD (jamais en argument : il apparaîtrait dans l'historique du shell).
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path

from .core import Vault, VaultError, fingerprint


def _password(name: str, confirm: bool = False) -> bytes:
    env = os.environ.get("VAULT_PASSWORD")
    if env:
        return env.encode("utf-8")
    pw = getpass.getpass(f"Mot de passe de {name} : ")
    if confirm and pw != getpass.getpass("Confirmation : "):
        raise SystemExit("les mots de passe ne correspondent pas")
    if len(pw) < 8:
        raise SystemExit("mot de passe trop court (8 caractères minimum)")
    return pw.encode("utf-8")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m vault", description="Coffre-fort de fichiers partagé")
    p.add_argument("--vault", default=os.environ.get("VAULT_DIR", "demo_vault"),
                   help="dossier partagé du coffre (défaut : demo_vault)")
    p.add_argument("--keystore", default=os.environ.get("VAULT_KEYSTORE", "demo_keystore"),
                   help="trousseau local des clés privées (défaut : demo_keystore)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="créer un coffre dont vous êtes le fondateur")
    s.add_argument("--name", required=True)

    s = sub.add_parser("create-identity", help="créer les clés d'un futur membre")
    s.add_argument("--name", required=True)
    s.add_argument("--out", required=True, help="carte publique à transmettre")

    s = sub.add_parser("add-member", help="ajouter un membre à partir de sa carte")
    s.add_argument("--as", dest="actor", required=True)
    s.add_argument("--card", required=True)

    s = sub.add_parser("revoke", help="révoquer un membre (rotation des clés)")
    s.add_argument("--as", dest="actor", required=True)
    s.add_argument("member")

    s = sub.add_parser("add", help="chiffrer et déposer un fichier (nouvelle version)")
    s.add_argument("--as", dest="actor", required=True)
    s.add_argument("path")
    s.add_argument("--name", help="nom dans le coffre (défaut : nom du fichier)")
    s.add_argument("--to", help="membres autorisés, séparés par des virgules (défaut : tous)")

    s = sub.add_parser("read", help="vérifier et déchiffrer un fichier")
    s.add_argument("--as", dest="actor", required=True)
    s.add_argument("name")
    s.add_argument("--version", type=int)
    s.add_argument("--out", help="fichier de sortie (défaut : affichage)")

    s = sub.add_parser("list", help="lister les fichiers accessibles")
    s.add_argument("--as", dest="actor", required=True)
    s.add_argument("--all", action="store_true", help="inclure les fichiers non accessibles")

    s = sub.add_parser("history", help="versions d'un fichier")
    s.add_argument("--as", dest="actor", required=True)
    s.add_argument("name")

    s = sub.add_parser("verify-log", help="vérifier et afficher le journal HMAC")
    s.add_argument("--as", dest="actor", required=True)

    sub.add_parser("members", help="afficher l'annuaire vérifié")
    return p


def run(args) -> None:
    if args.cmd == "init":
        v = Vault.init(args.vault, args.keystore, args.name, _password(args.name, confirm=True))
        print(f"Coffre créé dans {v.root}. Empreinte du fondateur : {v.founder_fingerprint()}")
        return
    if args.cmd == "create-identity":
        card = Vault.create_identity(args.keystore, args.name, _password(args.name, confirm=True))
        Path(args.out).write_text(json.dumps(card, indent=2), "utf-8")
        print(f"Carte publique écrite dans {args.out}")
        print(f"  empreinte chiffrement : {fingerprint(card['enc_pub'])}")
        print(f"  empreinte signature   : {fingerprint(card['sig_pub'])}")
        print("Vérifiez ces empreintes de vive voix avec le membre qui vous ajoute.")
        return

    v = Vault(args.vault, args.keystore)
    if args.cmd == "members":
        for name, m in v.members().items():
            print(f"{name:12} {m['status']:8} ajouté par {m['added_by']:10} sig={fingerprint(m['sig_pub'])}")
        return

    ident = v.unlock(args.actor, _password(args.actor))
    if args.cmd == "add-member":
        card = json.loads(Path(args.card).read_text("utf-8"))
        print(f"Ajout de {card['name']} — empreinte signature {fingerprint(card['sig_pub'])}")
        res = v.add_member(ident, card)
        print(f"{len(res['granted'])} version(s) rendues accessibles ; ignorées : {res['skipped'] or 'aucune'}")
    elif args.cmd == "revoke":
        res = v.revoke_member(ident, args.member)
        print(f"{args.member} révoqué. Nouvelles versions : {res['rotated'] or 'aucune'}")
        if res["not_rotated"]:
            print(f"ATTENTION, non rechiffrés (vous n'y avez pas accès) : {res['not_rotated']}")
        print("Clé du journal renouvelée.")
    elif args.cmd == "add":
        data = Path(args.path).read_bytes()
        name = args.name or Path(args.path).name
        to = [x.strip() for x in args.to.split(",")] if args.to else None
        ver = v.add_file(ident, name, data, to)
        print(f"{name} déposé (version {ver}) — SHA-256 du clair : {hashlib.sha256(data).hexdigest()}")
    elif args.cmd == "read":
        data, meta = v.read_file(ident, args.name, args.version)
        print(f"# {meta['filename']} v{meta['version']} — auteur {meta['author']}, "
              f"signature vérifiée ({meta['signed_by']})", file=sys.stderr)
        print(f"# SHA-256 : {hashlib.sha256(data).hexdigest()}", file=sys.stderr)
        if args.out:
            Path(args.out).write_bytes(data)
        else:
            sys.stdout.write(data.decode("utf-8", errors="replace"))
    elif args.cmd == "list":
        for f in v.list_files(ident, only_readable=not args.all):
            mark = "" if f.readable else "  (pas d'accès)"
            print(f"{f.filename:30} v{f.version:<3} auteur={f.author:8} signé par {f.signed_by}{mark}")
    elif args.cmd == "history":
        for h in v.history(ident, args.name):
            print(f"v{h['version']:<3} {h['created_at']}  auteur={h['author']:8} "
                  f"signé par {h['signed_by']:8} accès={','.join(h['recipients'])}")
    elif args.cmd == "verify-log":
        entries = v.verify_journal(ident)
        for e in entries:
            print(f"{e['seq']:>3} {e['time']} {e['actor']:8} {e['action']:14} {json.dumps(e['details'], ensure_ascii=False)}")
        print(f"Journal intègre : {len(entries)} entrée(s), chaîne HMAC-SHA-256 valide.")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        run(args)
    except (VaultError, PermissionError, FileNotFoundError, FileExistsError, ValueError) as e:
        print(f"REFUS : {e}", file=sys.stderr)
        return 1
    return 0
