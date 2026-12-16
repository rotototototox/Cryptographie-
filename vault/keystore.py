"""Gestion locale des clés privées d'un membre.

Chaque membre possède DEUX paires RSA distinctes :
- une paire de chiffrement (RSA-OAEP) pour recevoir les clés AES des fichiers ;
- une paire de signature (RSA-PSS) pour signer les fichiers qu'il dépose.

Séparer les usages évite qu'une faiblesse ou une compromission d'un usage
contamine l'autre, et permet de faire tourner les clés indépendamment.

Les clés privées sont stockées dans un « trousseau » local (keystore), en
dehors du dossier partagé, et toujours chiffrées par mot de passe.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from . import crypto_utils as cu

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")


def check_name(name: str) -> str:
    """Identifiants simples : évite les injections de chemin (../) dans le keystore."""
    if not NAME_RE.match(name):
        raise ValueError(f"identifiant invalide : {name!r} (a-z, 0-9, _ ou -)")
    return name


@dataclass
class Identity:
    """Un membre « déverrouillé » : ses clés privées sont en mémoire."""
    name: str
    enc_key: rsa.RSAPrivateKey
    sig_key: rsa.RSAPrivateKey

    @property
    def enc_pub_pem(self) -> str:
        return cu.public_key_to_pem(self.enc_key.public_key())

    @property
    def sig_pub_pem(self) -> str:
        return cu.public_key_to_pem(self.sig_key.public_key())


def create_identity(keystore: Path, name: str, password: bytes) -> Identity:
    """Génère les deux paires RSA et les enregistre chiffrées par mot de passe."""
    check_name(name)
    folder = Path(keystore) / name
    if folder.exists():
        raise FileExistsError(f"le membre {name} a déjà un trousseau dans {folder}")
    folder.mkdir(parents=True)
    ident = Identity(name, cu.generate_rsa_key(), cu.generate_rsa_key())
    for fname, key in (("enc_private.pem", ident.enc_key),
                       ("sig_private.pem", ident.sig_key)):
        path = folder / fname
        path.write_bytes(cu.private_key_to_pem(key, password))
        try:
            path.chmod(0o600)          # lisible par le seul propriétaire (POSIX)
        except OSError:
            pass
    return ident


def load_identity(keystore: Path, name: str, password: bytes) -> Identity:
    """Déverrouille les clés privées ; échoue si le mot de passe est faux."""
    check_name(name)
    folder = Path(keystore) / name
    try:
        enc = cu.load_private_key((folder / "enc_private.pem").read_bytes(), password)
        sig = cu.load_private_key((folder / "sig_private.pem").read_bytes(), password)
    except FileNotFoundError:
        raise FileNotFoundError(f"aucun trousseau pour {name} dans {keystore}") from None
    except (ValueError, TypeError):
        raise PermissionError(f"mot de passe incorrect pour {name}") from None
    return Identity(name, enc, sig)
