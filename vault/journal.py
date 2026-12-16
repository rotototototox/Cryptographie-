"""Journal des opérations protégé par HMAC-SHA-256 (niveau confirmé).

Format : un fichier JSON Lines, une entrée par ligne :
    {"entry": {...}, "mac": "<base64>"}

Chaque entrée contient le MAC de l'entrée précédente (champ "prev") : les
entrées forment une chaîne. Ainsi on détecte :
- la modification d'une entrée (son MAC ne correspond plus) ;
- la suppression ou l'inversion d'entrées au milieu (rupture de chaîne / seq).

La clé HMAC n'est PAS stockée en clair dans le dossier partagé : elle est
chiffrée avec RSA-OAEP pour chaque membre (comme les clés de fichiers), et
le fichier qui la contient est signé (RSA-PSS) par un membre actif, pour
qu'un intrus ne puisse pas la remplacer par une clé à lui.

Limites (voir le document) : un membre qui possède la clé HMAC peut réécrire
tout le journal ; la suppression des dernières entrées (troncature de la fin)
n'est détectée que si l'on a mémorisé la longueur du journal.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from . import crypto_utils as cu

GENESIS = "0" * 44   # "MAC" fictif précédant la première entrée


class JournalError(Exception):
    """Le journal a été modifié ou est illisible."""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def verify(path: Path, key: bytes) -> list[dict]:
    """Vérifie toute la chaîne ; renvoie les entrées ou lève JournalError."""
    prev = GENESIS
    entries = []
    for i, line in enumerate(read_lines(path), start=1):
        entry, mac = line.get("entry"), line.get("mac", "")
        if not isinstance(entry, dict):
            raise JournalError(f"ligne {i} : format invalide")
        if entry.get("seq") != i:
            raise JournalError(f"ligne {i} : numéro de séquence {entry.get('seq')} inattendu "
                               "(entrée supprimée, insérée ou déplacée)")
        if entry.get("prev") != prev:
            raise JournalError(f"ligne {i} : chaînage rompu avec l'entrée précédente")
        try:
            cu.hmac_verify(key, cu.canonical(entry), cu.b64d(mac))
        except (InvalidSignature, ValueError):
            raise JournalError(f"ligne {i} : HMAC invalide, l'entrée a été modifiée") from None
        entries.append(entry)
        prev = mac
    return entries


def append(path: Path, key: bytes, actor: str, action: str, details: dict) -> dict:
    """Ajoute une entrée après avoir vérifié la chaîne existante."""
    entries = verify(path, key)
    lines = read_lines(path)
    prev = lines[-1]["mac"] if lines else GENESIS
    entry = {"seq": len(entries) + 1, "prev": prev, "time": now(),
             "actor": actor, "action": action, "details": details}
    mac = cu.b64e(cu.hmac_sha256(key, cu.canonical(entry)))
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"entry": entry, "mac": mac}, sort_keys=True) + "\n")
    return entry


def rekey(path: Path, old_key: bytes, new_key: bytes) -> None:
    """Rotation de la clé HMAC (après une révocation).

    On vérifie d'abord tout le journal avec l'ancienne clé, puis on recalcule
    la chaîne avec la nouvelle. Le membre révoqué, qui ne connaît que
    l'ancienne clé, ne peut plus produire d'entrées valides.
    """
    entries = verify(path, old_key)
    prev = GENESIS
    out = []
    for entry in entries:
        entry = dict(entry, prev=prev)
        mac = cu.b64e(cu.hmac_sha256(new_key, cu.canonical(entry)))
        out.append(json.dumps({"entry": entry, "mac": mac}, sort_keys=True))
        prev = mac
    path.write_text("\n".join(out) + ("\n" if out else ""), "utf-8")
