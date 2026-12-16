"""Outils partagés par les scripts d'attaque (affichage, coffre corrigé temporaire)."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vault import Vault  # noqa: E402

PASSWORD = b"mot-de-passe-de-demo"   # données de démonstration uniquement


def title(text: str) -> None:
    print("\n" + "=" * 72 + f"\n{text}\n" + "=" * 72)


def secure_vault(*members: str) -> tuple[Vault, dict, tempfile.TemporaryDirectory]:
    """Crée un vrai coffre (version corrigée) dans un dossier temporaire."""
    tmp = tempfile.TemporaryDirectory()
    root, ks = Path(tmp.name) / "vault", Path(tmp.name) / "keystore"
    v = Vault.init(root, ks, members[0], PASSWORD)
    idents = {members[0]: v.unlock(members[0], PASSWORD)}
    for m in members[1:]:
        v.add_member(idents[members[0]], Vault.create_identity(ks, m, PASSWORD))
        idents[m] = v.unlock(m, PASSWORD)
    return v, idents, tmp


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))
