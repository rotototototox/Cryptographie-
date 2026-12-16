"""Attaque 1 — réutilisation du couple (clé, nonce) AES-GCM.

Scénario : Alice dépose deux versions du fichier « salaires.csv ». Le coffre
vulnérable réutilise la clé du fichier et un nonce fixe. Ève n'est PAS membre :
elle a seulement accès en lecture au dossier partagé. Elle connaît le contenu
de la version 1 (par exemple un modèle diffusé à toute l'entreprise).

GCM chiffre en mode compteur : C = P XOR flux(clé, nonce). Même clé + même
nonce => même flux, donc C1 XOR C2 = P1 XOR P2, et P2 = C1 XOR C2 XOR P1.
Ève retrouve la version 2 sans connaître aucune clé.
(La même faille permet aussi de retrouver la clé d'authentification GHASH et
donc de forger des chiffrés ; ce n'est pas exploité ici.)

Parade : chaque version a sa propre clé AES-256 et un nonce os.urandom(12).
"""

import json

from _common import secure_vault, title, xor
from vault import crypto_utils as cu
from vulnerable_vault import VulnerableVault

P1 = b"nom;salaire\nalice;3000\nbob;3100\ncarol;2900\n"          # connu d'Ève
P2 = b"nom;salaire\nalice;4200\nbob;3100\ncarol;5800\n"          # secret


def attack(c1: bytes, c2: bytes, known_p1: bytes) -> bytes:
    """Ce que fait Ève : uniquement des XOR sur des données publiques."""
    n = min(len(c1), len(c2), len(known_p1))
    return xor(xor(c1[:n], c2[:n]), known_p1[:n])


def main() -> None:
    title("ATTAQUE 1 — nonce fixe : version VULNÉRABLE")
    alice = cu.generate_rsa_key()
    vv = VulnerableVault(fixed_nonce=True)
    vv.add_member("alice", alice.public_key())
    r1 = vv.add_file("salaires.csv", P1)
    r2 = vv.add_file("salaires.csv", P2)
    print(f"nonce v1 = {r1['nonce'].hex()}  nonce v2 = {r2['nonce'].hex()}  (identiques)")
    recovered = attack(r1["ciphertext"], r2["ciphertext"], P1)
    print("Ève reconstruit la version 2 :\n" + recovered.decode(errors="replace"))
    ok_vuln = recovered == P2
    print(f"=> attaque {'RÉUSSIE' if ok_vuln else 'échouée'} sur la version vulnérable")

    title("ATTAQUE 1 — même attaque sur la version CORRIGÉE")
    v, ids, tmp = secure_vault("alice")
    v.add_file(ids["alice"], "salaires.csv", P1)
    v.add_file(ids["alice"], "salaires.csv", P2)
    recs = [json.loads(p.read_text()) for p in v._versions("salaires.csv")]
    n1, n2 = (cu.b64d(r["nonce"]) for r in recs)
    c1, c2 = (cu.b64d(r["ciphertext"]) for r in recs)
    print(f"nonce v1 = {n1.hex()}\nnonce v2 = {n2.hex()}  (différents, et clés différentes)")
    recovered = attack(c1, c2, P1)
    ok_fixed = recovered == P2
    print("Résultat d'Ève :", recovered[:40], "…")
    print(f"=> attaque {'RÉUSSIE (problème !)' if ok_fixed else 'ÉCHOUÉE : charabia, la parade fonctionne'}")
    tmp.cleanup()
    assert ok_vuln and not ok_fixed


if __name__ == "__main__":
    main()
