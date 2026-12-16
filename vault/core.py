"""Cœur du coffre-fort de fichiers partagé.

Organisation du dossier partagé (tout y est public ou chiffré) :

    <coffre>/
      registry/v0001.json, v0002.json …   annuaire des membres, versions signées
      files/<sha256(nom)[:32]>/v0001.json  versions chiffrées et signées d'un fichier
      hmac_key.json                        clé HMAC du journal, chiffrée par membre, signée
      journal.jsonl                        journal chaîné protégé par HMAC-SHA-256

Organisation du trousseau local de chaque membre (jamais partagé) :

    <keystore>/<nom>/enc_private.pem   clé privée OAEP, chiffrée par mot de passe
    <keystore>/<nom>/sig_private.pem   clé privée PSS, chiffrée par mot de passe
    <keystore>/<nom>/trust.json        ancre de confiance : empreinte du fondateur
                                       + plus haute version d'annuaire déjà vue
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag

from . import crypto_utils as cu
from . import journal
from .keystore import Identity, check_name, create_identity, load_identity

FILE_FORMAT = "vault-file-v1"


class VaultError(Exception):
    """Refus du coffre : intégrité, authenticité ou droits d'accès."""


def fingerprint(pem: str) -> str:
    """Empreinte SHA-256 d'une clé publique, lisible pour une comparaison orale."""
    h = hashlib.sha256(pem.encode("ascii")).hexdigest()[:32]
    return ":".join(h[i:i + 4] for i in range(0, len(h), 4))


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), "utf-8")
    tmp.replace(path)           # écriture atomique : pas de fichier à moitié écrit


def _check_filename(filename: str) -> str:
    if not filename or len(filename) > 255 or any(ord(c) < 32 for c in filename):
        raise VaultError(f"nom de fichier invalide : {filename!r}")
    return filename


@dataclass
class FileInfo:
    filename: str
    version: int
    author: str
    signed_by: str
    created_at: str
    readable: bool


class Vault:
    def __init__(self, root: Path | str, keystore: Path | str):
        self.root = Path(root)
        self.keystore = Path(keystore)

    # ------------------------------------------------------------------
    # Chemins
    # ------------------------------------------------------------------
    @property
    def registry_dir(self) -> Path:
        return self.root / "registry"

    @property
    def journal_path(self) -> Path:
        return self.root / "journal.jsonl"

    @property
    def hmac_path(self) -> Path:
        return self.root / "hmac_key.json"

    def _file_dir(self, filename: str) -> Path:
        # Le nom réel reste dans l'enregistrement (et sert d'AAD) ; le dossier
        # porte une empreinte pour éviter toute injection de chemin.
        return self.root / "files" / hashlib.sha256(filename.encode("utf-8")).hexdigest()[:32]

    # ------------------------------------------------------------------
    # Création du coffre et des identités
    # ------------------------------------------------------------------
    @classmethod
    def init(cls, root, keystore, founder: str, password: bytes) -> "Vault":
        """Crée un coffre vide dont `founder` est le premier membre."""
        v = cls(root, keystore)
        if v.registry_dir.exists():
            raise VaultError(f"un coffre existe déjà dans {v.root}")
        ident = create_identity(v.keystore, founder, password)
        body = {
            "version": 1, "action": "init", "updated_by": founder, "time": journal.now(),
            "members": {founder: v._member_entry(ident.enc_pub_pem, ident.sig_pub_pem, founder)},
        }
        v._write_registry(ident, body)
        v._pin_trust(founder, v._load_registry_chain()[0])
        hkey = cu.new_hmac_key()
        v._write_hmac_key(ident, hkey, 1, body["members"])
        journal.append(v.journal_path, hkey, founder, "init", {"founder": founder})
        return v

    @staticmethod
    def create_identity(keystore, name: str, password: bytes) -> dict:
        """Crée les clés d'un futur membre et renvoie sa « carte » publique.

        La carte (clés publiques uniquement) est transmise à un membre existant
        qui l'ajoute au coffre ; l'empreinte se vérifie de vive voix.
        """
        ident = create_identity(Path(keystore), name, password)
        return {"name": name, "enc_pub": ident.enc_pub_pem, "sig_pub": ident.sig_pub_pem}

    @staticmethod
    def _member_entry(enc_pub: str, sig_pub: str, added_by: str) -> dict:
        return {"enc_pub": enc_pub, "sig_pub": sig_pub, "status": "active",
                "added_by": added_by, "added_at": journal.now()}

    def unlock(self, name: str, password: bytes) -> Identity:
        """Déverrouille un membre et vérifie que ses clés sont bien celles de l'annuaire."""
        ident = load_identity(self.keystore, name, password)
        members = self.members(ident.name)
        m = members.get(name)
        if m is None or m["status"] != "active":
            raise VaultError(f"{name} n'est pas un membre actif du coffre")
        if m["enc_pub"] != ident.enc_pub_pem or m["sig_pub"] != ident.sig_pub_pem:
            raise VaultError(f"les clés locales de {name} ne correspondent pas à l'annuaire")
        return ident

    # ------------------------------------------------------------------
    # Annuaire des membres : versions successives signées
    # ------------------------------------------------------------------
    def _write_registry(self, signer: Identity, body: dict) -> None:
        sig = cu.sign(signer.sig_key, cu.canonical(body))
        _write_json(self.registry_dir / f"v{body['version']:04d}.json",
                    {"body": body, "signature": cu.b64e(sig)})

    def _load_registry_chain(self) -> list[dict]:
        """Vérifie toute la chaîne de l'annuaire et renvoie les versions.

        Règles vérifiées à chaque version n :
        - la version n est signée par un membre ACTIF dans la version n-1
          (la v1 est signée par le fondateur lui-même) ;
        - les clés d'un membre existant ne changent jamais (pas de substitution) ;
        - un membre révoqué le reste (pas de « dé-révocation »).
        """
        paths = sorted(self.registry_dir.glob("v*.json"))
        if not paths:
            raise VaultError(f"aucun coffre dans {self.root}")
        chain: list[dict] = []
        for n, path in enumerate(paths, start=1):
            rec = json.loads(path.read_text("utf-8"))
            body, sig = rec["body"], cu.b64d(rec["signature"])
            if body.get("version") != n or path.name != f"v{n:04d}.json":
                raise VaultError(f"annuaire : version {n} manquante ou déplacée")
            signer = body["updated_by"]
            ref = body["members"] if n == 1 else chain[-1]["members"]
            if signer not in ref or ref[signer]["status"] != "active":
                raise VaultError(f"annuaire v{n} : signé par {signer}, qui n'était pas membre actif")
            try:
                cu.verify(cu.load_public_key(ref[signer]["sig_pub"]), sig, cu.canonical(body))
            except InvalidSignature:
                raise VaultError(f"annuaire v{n} : signature invalide") from None
            if n > 1:
                for name, old in chain[-1]["members"].items():
                    new = body["members"].get(name)
                    if new is None or new["enc_pub"] != old["enc_pub"] or new["sig_pub"] != old["sig_pub"]:
                        raise VaultError(f"annuaire v{n} : clés de {name} modifiées ou supprimées")
                    if old["status"] == "revoked" and new["status"] != "revoked":
                        raise VaultError(f"annuaire v{n} : {name} a été révoqué, il ne peut pas revenir")
            chain.append(body)
        return chain

    def _trust_path(self, name: str) -> Path:
        return self.keystore / check_name(name) / "trust.json"

    def _pin_trust(self, name: str, v1: dict) -> None:
        founder = v1["updated_by"]
        fpr = fingerprint(v1["members"][founder]["sig_pub"])
        _write_json(self._trust_path(name), {"founder": founder, "founder_fpr": fpr, "max_version": 1})

    def members(self, viewer: str | None = None) -> dict:
        """Annuaire courant vérifié. Si `viewer` est donné, on contrôle aussi
        l'ancre de confiance locale (fondateur épinglé, pas de retour arrière)."""
        chain = self._load_registry_chain()
        if viewer is not None:
            tp = self._trust_path(viewer)
            if not tp.exists():
                # Premier usage : on épingle le fondateur (TOFU). Son empreinte
                # doit être comparée de vive voix avec celle du fondateur.
                self._pin_trust(viewer, chain[0])
            trust = json.loads(tp.read_text("utf-8"))
            v1 = chain[0]
            if fingerprint(v1["members"][v1["updated_by"]]["sig_pub"]) != trust["founder_fpr"]:
                raise VaultError("le fondateur de l'annuaire ne correspond pas à l'empreinte épinglée")
            if len(chain) < trust["max_version"]:
                raise VaultError(f"retour arrière de l'annuaire détecté (v{len(chain)} < "
                                 f"v{trust['max_version']} déjà vue)")
            trust["max_version"] = len(chain)
            _write_json(tp, trust)
        return chain[-1]["members"]

    def founder_fingerprint(self) -> str:
        v1 = self._load_registry_chain()[0]
        return fingerprint(v1["members"][v1["updated_by"]]["sig_pub"])

    def _new_registry_version(self, signer: Identity, action: str, members: dict) -> None:
        chain = self._load_registry_chain()
        body = {"version": len(chain) + 1, "action": action, "updated_by": signer.name,
                "time": journal.now(), "members": members}
        self._write_registry(signer, body)
        self.members(signer.name)        # revérifie et met à jour l'ancre locale

    # ------------------------------------------------------------------
    # Clé HMAC du journal
    # ------------------------------------------------------------------
    def _write_hmac_key(self, signer: Identity, key: bytes, key_version: int, members: dict) -> None:
        wrapped = {name: cu.b64e(cu.wrap_key(cu.load_public_key(m["enc_pub"]), key))
                   for name, m in members.items() if m["status"] == "active"}
        body = {"key_version": key_version, "signed_by": signer.name,
                "time": journal.now(), "wrapped": wrapped}
        sig = cu.sign(signer.sig_key, cu.canonical(body))
        _write_json(self.hmac_path, {"body": body, "signature": cu.b64e(sig)})

    def _hmac_key(self, ident: Identity) -> tuple[bytes, int]:
        rec = json.loads(self.hmac_path.read_text("utf-8"))
        body = rec["body"]
        members = self.members()
        signer = members.get(body["signed_by"])
        if signer is None or signer["status"] != "active":
            raise VaultError("clé HMAC signée par un non-membre")
        try:
            cu.verify(cu.load_public_key(signer["sig_pub"]), cu.b64d(rec["signature"]),
                      cu.canonical(body))
        except InvalidSignature:
            raise VaultError("fichier de clé HMAC falsifié") from None
        if ident.name not in body["wrapped"]:
            raise VaultError(f"{ident.name} n'a pas la clé du journal")
        return cu.unwrap_key(ident.enc_key, cu.b64d(body["wrapped"][ident.name])), body["key_version"]

    def _log(self, ident: Identity, action: str, details: dict) -> None:
        key, _ = self._hmac_key(ident)
        journal.append(self.journal_path, key, ident.name, action, details)

    def verify_journal(self, ident: Identity) -> list[dict]:
        key, _ = self._hmac_key(ident)
        try:
            return journal.verify(self.journal_path, key)
        except journal.JournalError as e:
            raise VaultError(f"journal falsifié : {e}") from None

    # ------------------------------------------------------------------
    # Fichiers : écriture, signature, vérification, lecture
    # ------------------------------------------------------------------
    @staticmethod
    def _signed_part(rec: dict) -> bytes:
        """Représentation déterministe signée : nom, version, auteur, nonce,
        chiffré, clés AES chiffrées + identifiants des membres autorisés."""
        return cu.canonical({k: v for k, v in rec.items() if k != "signature"})

    def _sign_record(self, ident: Identity, rec: dict) -> dict:
        rec = dict(rec, signed_by=ident.name)
        rec["signature"] = cu.b64e(cu.sign(ident.sig_key, self._signed_part(rec)))
        return rec

    def _versions(self, filename: str) -> list[Path]:
        return sorted(self._file_dir(filename).glob("v*.json"))

    def _load_record(self, filename: str, version: int, members: dict) -> dict:
        """Charge une version et vérifie signature + cohérence AVANT tout déchiffrement."""
        path = self._file_dir(filename) / f"v{version:04d}.json"
        if not path.exists():
            raise VaultError(f"{filename} v{version} introuvable")
        rec = json.loads(path.read_text("utf-8"))
        if rec.get("format") != FILE_FORMAT:
            raise VaultError(f"format inconnu : {rec.get('format')}")
        if rec.get("filename") != filename or rec.get("version") != version:
            raise VaultError("l'enregistrement ne correspond pas au fichier demandé "
                             "(renommé ou déplacé)")
        signer = members.get(rec.get("signed_by"))
        if signer is None or signer["status"] != "active":
            raise VaultError(f"signataire {rec.get('signed_by')!r} inconnu ou révoqué : refus")
        try:
            cu.verify(cu.load_public_key(signer["sig_pub"]), cu.b64d(rec["signature"]),
                      self._signed_part(rec))
        except (InvalidSignature, KeyError, ValueError):
            raise VaultError(f"signature invalide sur {filename} v{version} : refus") from None
        return rec

    def _decrypt_record(self, ident: Identity, rec: dict, aad_name: str) -> tuple[bytes, bytes]:
        wrapped = rec["wrapped_keys"].get(ident.name)
        if wrapped is None:
            raise VaultError(f"{ident.name} n'est pas autorisé à lire {rec['filename']} v{rec['version']}")
        try:
            key = cu.unwrap_key(ident.enc_key, cu.b64d(wrapped))
            data = cu.aes_decrypt(key, cu.b64d(rec["nonce"]), cu.b64d(rec["ciphertext"]),
                                  aad_name.encode("utf-8"))
        except (InvalidTag, ValueError):
            raise VaultError("échec de la vérification AES-GCM : chiffré, nonce ou nom modifié") from None
        return data, key

    def _encrypt_new_version(self, ident: Identity, filename: str, data: bytes,
                             recipients: list[str], author: str, members: dict) -> dict:
        """Nouvelle version = NOUVELLE clé AES-256 + nonce aléatoire de 12 octets.

        Comme chaque clé ne sert qu'à un seul chiffrement, le couple (clé, nonce)
        ne peut jamais se répéter.
        """
        version = len(self._versions(filename)) + 1
        key, nonce = cu.new_aes_key(), cu.new_nonce()
        ct = cu.aes_encrypt(key, nonce, data, filename.encode("utf-8"))
        wrapped = {r: cu.b64e(cu.wrap_key(cu.load_public_key(members[r]["enc_pub"]), key))
                   for r in sorted(set(recipients))}
        rec = {"format": FILE_FORMAT, "filename": filename, "version": version,
               "author": author, "created_at": journal.now(),
               "nonce": cu.b64e(nonce), "ciphertext": cu.b64e(ct), "wrapped_keys": wrapped}
        rec = self._sign_record(ident, rec)
        _write_json(self._file_dir(filename) / f"v{version:04d}.json", rec)
        return rec

    def add_file(self, ident: Identity, filename: str, data: bytes,
                 recipients: list[str] | None = None) -> int:
        """Ajoute un fichier (ou une nouvelle version) ; renvoie le numéro de version."""
        _check_filename(filename)
        members = self.members(ident.name)
        active = [n for n, m in members.items() if m["status"] == "active"]
        recipients = active if recipients is None else list(recipients)
        for r in recipients:
            if r not in active:
                raise VaultError(f"{r} n'est pas un membre actif")
        if ident.name not in recipients:
            recipients.append(ident.name)          # l'auteur garde l'accès
        rec = self._encrypt_new_version(ident, filename, data, recipients, ident.name, members)
        self._log(ident, "add_file", {"file": filename, "version": rec["version"],
                                      "recipients": sorted(rec["wrapped_keys"])})
        # On ne journalise PAS l'empreinte du clair : le journal est lisible
        # par quiconque accède au dossier, et un hash permettrait de tester
        # des contenus devinés.
        return rec["version"]

    def read_file(self, ident: Identity, filename: str, version: int | None = None) -> tuple[bytes, dict]:
        members = self.members(ident.name)
        versions = self._versions(filename)
        if not versions:
            raise VaultError(f"fichier inconnu : {filename}")
        version = version or len(versions)
        rec = self._load_record(filename, version, members)
        data, _ = self._decrypt_record(ident, rec, filename)
        return data, {k: rec[k] for k in ("filename", "version", "author", "signed_by", "created_at")}

    def list_files(self, ident: Identity, only_readable: bool = True) -> list[FileInfo]:
        """Liste les fichiers (dernière version). Les versions invalides sont signalées."""
        members = self.members(ident.name)
        out = []
        files_dir = self.root / "files"
        for d in sorted(files_dir.iterdir()) if files_dir.exists() else []:
            paths = sorted(d.glob("v*.json"))
            if not paths:
                continue
            name = json.loads(paths[-1].read_text("utf-8")).get("filename", "?")
            try:
                rec = self._load_record(name, len(paths), members)
            except VaultError as e:
                out.append(FileInfo(f"{name} [INVALIDE : {e}]", len(paths), "?", "?", "?", False))
                continue
            readable = ident.name in rec["wrapped_keys"]
            if readable or not only_readable:
                out.append(FileInfo(name, rec["version"], rec["author"], rec["signed_by"],
                                    rec["created_at"], readable))
        return out

    def _all_files(self) -> list[str]:
        files_dir = self.root / "files"
        names = []
        for d in sorted(files_dir.iterdir()) if files_dir.exists() else []:
            paths = sorted(d.glob("v*.json"))
            if paths:
                names.append(json.loads(paths[-1].read_text("utf-8"))["filename"])
        return names

    # ------------------------------------------------------------------
    # Gestion des membres (niveau confirmé)
    # ------------------------------------------------------------------
    def add_member(self, ident: Identity, card: dict) -> dict:
        """Ajoute un membre à partir de sa carte publique.

        1. nouvelle version signée de l'annuaire ;
        2. la clé AES de chaque version existante (lisible par l'acteur) est
           chiffrée avec RSA-OAEP pour le nouveau membre, puis la version est
           contre-signée par l'acteur ;
        3. la clé HMAC du journal est aussi chiffrée pour lui.
        """
        name = check_name(card["name"])
        cu.load_public_key(card["enc_pub"]); cu.load_public_key(card["sig_pub"])
        members = self.members(ident.name)
        if name in members:
            raise VaultError(f"{name} est déjà (ou a déjà été) membre ; un nom révoqué ne se réutilise pas")
        if card["enc_pub"] == card["sig_pub"]:
            raise VaultError("les paires de chiffrement et de signature doivent être distinctes")
        members = dict(members)
        members[name] = self._member_entry(card["enc_pub"], card["sig_pub"], ident.name)
        self._new_registry_version(ident, f"add:{name}", members)

        new_pub = cu.load_public_key(card["enc_pub"])
        granted, skipped = [], []
        for filename in self._all_files():
            for p in self._versions(filename):
                version = int(p.stem[1:])
                rec = self._load_record(filename, version, members)
                if ident.name not in rec["wrapped_keys"]:
                    skipped.append(f"{filename} v{version}")
                    continue
                _, key = self._decrypt_record(ident, rec, filename)   # vérifie aussi le tag
                rec["wrapped_keys"][name] = cu.b64e(cu.wrap_key(new_pub, key))
                rec = self._sign_record(ident, {k: v for k, v in rec.items() if k != "signature"})
                _write_json(p, rec)
                granted.append(f"{filename} v{version}")

        key, kv = self._hmac_key(ident)
        self._write_hmac_key(ident, key, kv, members)
        self._log(ident, "add_member", {"member": name, "fingerprint_enc": fingerprint(card["enc_pub"]),
                                        "fingerprint_sig": fingerprint(card["sig_pub"]),
                                        "granted": len(granted)})
        return {"granted": granted, "skipped": skipped}

    def revoke_member(self, ident: Identity, name: str) -> dict:
        """Révoque un membre et fait tourner les clés.

        1. l'annuaire marque le membre « revoked » (définitif) ;
        2. chaque fichier dont la dernière version lui était accessible est
           rechiffré dans une NOUVELLE version avec une NOUVELLE clé AES,
           chiffrée uniquement pour les membres encore autorisés ;
        3. les versions qu'il avait signées sont contre-signées par l'acteur,
           pour que plus rien de valide ne dépende de sa clé de signature ;
        4. nouvelle clé HMAC, journal re-chaîné, clé chiffrée pour les restants.

        Limite : les anciennes versions qu'il a déjà pu lire ou copier restent
        lisibles par lui ; la révocation protège les versions postérieures.
        """
        members = self.members(ident.name)
        if name not in members or members[name]["status"] != "active":
            raise VaultError(f"{name} n'est pas un membre actif")
        if name == ident.name:
            raise VaultError("un membre ne peut pas se révoquer lui-même")
        old_members = members
        members = json.loads(json.dumps(members))
        members[name].update(status="revoked", revoked_by=ident.name, revoked_at=journal.now())
        old_hkey, kv = self._hmac_key(ident)          # avant la révocation
        self._new_registry_version(ident, f"revoke:{name}", members)

        rotated, cannot, resigned = [], [], []
        for filename in self._all_files():
            paths = self._versions(filename)
            # Étape 3 : contre-signature (vérification avec l'ancien annuaire)
            for p in paths:
                version = int(p.stem[1:])
                rec = self._load_record(filename, version, old_members)
                if rec["signed_by"] == name:
                    rec = self._sign_record(ident, {k: v for k, v in rec.items() if k != "signature"})
                    _write_json(p, rec)
                    resigned.append(f"{filename} v{version}")
            # Étape 2 : rotation si la dernière version lui était accessible
            last = self._load_record(filename, len(paths), members)
            if name not in last["wrapped_keys"]:
                continue
            remaining = [r for r in last["wrapped_keys"]
                         if r in members and members[r]["status"] == "active"]
            if not remaining:
                continue          # plus aucun membre autorisé : rien à protéger
            if ident.name not in last["wrapped_keys"]:
                cannot.append(filename)   # un des membres restants devra le faire
                continue
            data, _ = self._decrypt_record(ident, last, filename)
            new = self._encrypt_new_version(ident, filename, data, remaining, last["author"], members)
            rotated.append(f"{filename} v{new['version']}")

        new_hkey = cu.new_hmac_key()
        journal.rekey(self.journal_path, old_hkey, new_hkey)
        self._write_hmac_key(ident, new_hkey, kv + 1, members)
        self._log(ident, "revoke_member", {"member": name, "rotated": rotated,
                                           "not_rotated": cannot, "hmac_key_version": kv + 1})
        return {"rotated": rotated, "not_rotated": cannot, "resigned": resigned}

    def history(self, ident: Identity, filename: str) -> list[dict]:
        members = self.members(ident.name)
        out = []
        for p in self._versions(filename):
            rec = self._load_record(filename, int(p.stem[1:]), members)
            out.append({"version": rec["version"], "author": rec["author"],
                        "signed_by": rec["signed_by"], "created_at": rec["created_at"],
                        "recipients": sorted(rec["wrapped_keys"]),
                        "readable": ident.name in rec["wrapped_keys"]})
        return out
