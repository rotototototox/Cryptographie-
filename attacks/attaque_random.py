"""Attaque 2 — clés générées avec `random` et une graine prévisible.

Scénario : le coffre vulnérable fait random.seed(heure en secondes) puis tire
la clé AES et le nonce avec random. L'heure de dépôt est visible (date du
fichier, champ created_at, journal…). Ève essaie toutes les graines d'une
fenêtre de ± 1 heure (7 201 essais) : le tag AES-GCM lui indique sans
ambiguïté la bonne clé. Aucune clé privée RSA n'est nécessaire.

Parade : AESGCM.generate_key(bit_length=256) et os.urandom(12), qui puisent
dans le générateur cryptographique du système (2^256 clés possibles).
"""

import json
import random
import time

from cryptography.exceptions import InvalidTag

from _common import secure_vault, title
from vault import crypto_utils as cu
from vulnerable_vault import VulnerableVault

SECRET = b"Projet Orion : lancement le 3 mars, budget 1,2 M EUR"
WINDOW = 3600


def brute_force(rec: dict, around: int) -> tuple[bytes, int] | None:
    """Ce que fait Ève : rejoue le générateur pour chaque graine plausible."""
    ct, aad = rec["ciphertext"], rec["filename"].encode()
    for seed in range(around - WINDOW, around + WINDOW + 1):
        rng = random.Random(seed)
        key, nonce = rng.randbytes(32), rng.randbytes(12)
        if nonce != rec["nonce"]:
            continue        # le nonce stocké en clair permet même de filtrer sans déchiffrer
        try:
            return cu.aes_decrypt(key, nonce, ct, aad), seed
        except InvalidTag:
            continue
    return None


def main() -> None:
    title("ATTAQUE 2 — clés tirées avec random : version VULNÉRABLE")
    vv = VulnerableVault(insecure_random=True)
    vv.add_member("alice", cu.generate_rsa_key().public_key())
    rec = vv.add_file("projet.txt", SECRET)
    guess = rec["created_at"] + 1234           # Ève ne connaît l'heure qu'à ~20 min près
    t0 = time.perf_counter()
    found = brute_force(rec, guess)
    dt = time.perf_counter() - t0
    if found:
        print(f"Graine trouvée : {found[1]} en {dt:.2f} s\nClair retrouvé : {found[0].decode()}")
    ok_vuln = found is not None and found[0] == SECRET
    print(f"=> attaque {'RÉUSSIE' if ok_vuln else 'échouée'} sur la version vulnérable")

    title("ATTAQUE 2 — même attaque sur la version CORRIGÉE")
    v, ids, tmp = secure_vault("alice")
    v.add_file(ids["alice"], "projet.txt", SECRET)
    raw = json.loads(v._versions("projet.txt")[0].read_text())
    rec2 = {"filename": raw["filename"], "nonce": cu.b64d(raw["nonce"]),
            "ciphertext": cu.b64d(raw["ciphertext"])}
    found2 = brute_force(rec2, int(time.time()))
    print(f"Graines essayées : {2 * WINDOW + 1}, clé trouvée : {found2 is not None}")
    print("=> attaque ÉCHOUÉE : la clé vient de os.urandom, aucune graine à deviner"
          if found2 is None else "=> PROBLÈME : clé retrouvée")
    tmp.cleanup()
    assert ok_vuln and found2 is None


if __name__ == "__main__":
    main()
