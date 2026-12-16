"""Attaque 3 — révocation « oubliée ».

Scénario : Bob est membre, lit « strategie.txt » v1 et garde discrètement la
clé AES qu'il a déchiffrée avec sa clé privée. Il est ensuite révoqué. Alice
dépose une version 2 confidentielle. Bob a toujours accès en lecture au
dossier partagé (copie, sauvegarde, ancien montage réseau…).

Version vulnérable : la révocation retire Bob de la liste mais la clé du
fichier n'est pas renouvelée => la v2 est chiffrée avec la même clé et Bob
la déchiffre avec la clé qu'il a gardée.

Version corrigée : la révocation fait tourner la clé (nouvelle version avec
une clé fraîche chiffrée seulement pour les membres restants), et toute
nouvelle version a de toute façon sa propre clé. La clé gardée par Bob ne
sert plus à rien (le tag GCM échoue).
Limite assumée : Bob peut toujours relire la v1 qu'il avait déjà.
"""

import json

from cryptography.exceptions import InvalidTag

from _common import secure_vault, title
from vault import crypto_utils as cu
from vulnerable_vault import VulnerableVault

V1 = b"Strategie 2027 : version de travail."
V2 = b"Strategie 2027 : rachat de la societe X le 15 janvier (CONFIDENTIEL)."


def bob_tries(saved_key: bytes, rec: dict) -> bytes | None:
    """Ce que fait Bob révoqué : il essaie sa vieille clé sur la nouvelle version."""
    try:
        return cu.aes_decrypt(saved_key, rec["nonce"], rec["ciphertext"], rec["filename"].encode())
    except InvalidTag:
        return None


def main() -> None:
    title("ATTAQUE 3 — révocation oubliée : version VULNÉRABLE")
    alice, bob = cu.generate_rsa_key(), cu.generate_rsa_key()
    vv = VulnerableVault(forget_revocation=True)
    vv.add_member("alice", alice.public_key())
    vv.add_member("bob", bob.public_key())
    vv.add_file("strategie.txt", V1)
    _, bob_saved_key = vv.read_file("bob", bob, "strategie.txt")
    vv.revoke("bob")
    rec = vv.add_file("strategie.txt", V2)
    print(f"Membres autorisés sur v2 : {sorted(rec['wrapped'])}  (Bob n'y est plus)")
    leaked = bob_tries(bob_saved_key, rec)
    print(f"Bob déchiffre la v2 avec sa vieille clé : {leaked}")
    ok_vuln = leaked == V2
    print(f"=> attaque {'RÉUSSIE' if ok_vuln else 'échouée'} sur la version vulnérable")

    title("ATTAQUE 3 — même attaque sur la version CORRIGÉE")
    v, ids, tmp = secure_vault("alice", "bob")
    v.add_file(ids["alice"], "strategie.txt", V1)
    raw1 = json.loads(v._versions("strategie.txt")[0].read_text())
    bob_saved_key = cu.unwrap_key(ids["bob"].enc_key, cu.b64d(raw1["wrapped_keys"]["bob"]))
    res = v.revoke_member(ids["alice"], "bob")
    print(f"Rotation effectuée : {res['rotated']}")
    v.add_file(ids["alice"], "strategie.txt", V2)
    blocked = True
    for p in v._versions("strategie.txt")[1:]:
        raw = json.loads(p.read_text())
        rec = {"filename": raw["filename"], "nonce": cu.b64d(raw["nonce"]),
               "ciphertext": cu.b64d(raw["ciphertext"])}
        got = bob_tries(bob_saved_key, rec)
        print(f"{p.stem} : clé de Bob présente ? {'bob' in raw['wrapped_keys']} ; "
              f"vieille clé -> {'DÉCHIFFRÉ' if got else 'InvalidTag (refus)'}")
        blocked &= got is None and "bob" not in raw["wrapped_keys"]
    print("=> attaque ÉCHOUÉE : la parade fonctionne" if blocked else "=> PROBLÈME")
    print("(Limite : Bob garde la v1 qu'il avait déjà lue.)")
    tmp.cleanup()
    assert ok_vuln and blocked


if __name__ == "__main__":
    main()
