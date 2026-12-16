"""Démonstration complète pour la soutenance (≈ 10 minutes).

    python demo.py

Déroulé : création du coffre, ajout de membres, dépôt et lecture, contrôle
d'accès, quatre falsifications refusées, révocation avec rotation des clés,
journal HMAC et détection de sa modification. Tout se passe dans un dossier
temporaire avec des données fictives.
"""

import json
import shutil
import tempfile
from pathlib import Path

from vault import Vault, VaultError, fingerprint

PW = b"mot-de-passe-de-demo"


def step(text):
    print(f"\n--- {text}")


def expect_refusal(label, fn):
    try:
        fn()
        print(f"  [!!] {label} : ACCEPTÉ (problème)")
    except VaultError as e:
        print(f"  [OK] {label} -> refus : {e}")


def main():
    tmp = Path(tempfile.mkdtemp(prefix="coffre_demo_"))
    root, ks = tmp / "dossier_partage", tmp / "trousseaux"

    step("1. Alice crée le coffre (2 paires RSA-3072 protégées par mot de passe)")
    v = Vault.init(root, ks, "alice", PW)
    alice = v.unlock("alice", PW)
    print(f"  empreinte du fondateur : {v.founder_fingerprint()}")
    print("  début de la clé privée stockée :",
          (ks / "alice" / "sig_private.pem").read_text().splitlines()[0])

    step("2. Bob et Carol créent leurs clés ; Alice les ajoute après vérification des empreintes")
    for name in ("bob", "carol"):
        card = Vault.create_identity(ks, name, PW)
        print(f"  {name} : signature {fingerprint(card['sig_pub'])}")
        v.add_member(alice, card)
    bob, carol = v.unlock("bob", PW), v.unlock("carol", PW)

    step("3. Dépôts : un fichier pour tous, un fichier réservé à Alice et Bob")
    v.add_file(alice, "budget_2027.csv", b"poste;montant\nserveurs;42000\nformation;8000\n")
    v.add_file(bob, "rh/entretien_dupont.txt", b"Entretien annuel (fictif) : objectifs atteints.", ["alice"])
    for who in (alice, carol):
        print(f"  fichiers accessibles à {who.name} :",
              [f"{f.filename} v{f.version}" for f in v.list_files(who)])
    data, meta = v.read_file(carol, "budget_2027.csv")
    print(f"  Carol lit budget_2027.csv (signé par {meta['signed_by']}) :", data.decode().splitlines()[1])
    expect_refusal("Carol lit le fichier RH", lambda: v.read_file(carol, "rh/entretien_dupont.txt"))

    step("4. Falsifications dans le dossier partagé")
    rec_path = v._versions("budget_2027.csv")[0]
    original = rec_path.read_text()

    def tamper(mutator):
        rec = json.loads(original)
        mutator(rec)
        rec_path.write_text(json.dumps(rec))

    def flip_ct(rec):
        ct = bytearray(__import__("base64").b64decode(rec["ciphertext"])); ct[5] ^= 1
        rec["ciphertext"] = __import__("base64").b64encode(bytes(ct)).decode()
    tamper(flip_ct)
    expect_refusal("1 bit du chiffré modifié", lambda: v.read_file(carol, "budget_2027.csv"))
    tamper(lambda r: r.update(signature=r["signature"][:-8] + "AAAAAAA="))
    expect_refusal("signature modifiée", lambda: v.read_file(carol, "budget_2027.csv"))
    tamper(lambda r: r["wrapped_keys"].pop("carol"))
    expect_refusal("liste des clés chiffrées modifiée", lambda: v.read_file(alice, "budget_2027.csv"))
    rec_path.write_text(original)
    # Renommage : on copie l'enregistrement sous un autre nom de fichier
    other = v._file_dir("budget_2026.csv"); other.mkdir(parents=True)
    shutil.copy(rec_path, other / "v0001.json")
    expect_refusal("fichier renommé en budget_2026.csv", lambda: v.read_file(carol, "budget_2026.csv"))
    shutil.rmtree(other)
    print("  enregistrement restauré :", v.read_file(carol, "budget_2027.csv")[0][:13])

    step("5. Révocation de Bob : rotation des clés et de la clé du journal")
    res = v.revoke_member(alice, "bob")
    print(f"  nouvelles versions : {res['rotated']}")
    for h in v.history(alice, "budget_2027.csv"):
        print(f"  budget v{h['version']} accès={h['recipients']}")
    try:
        v.unlock("bob", PW)
    except VaultError as e:
        print(f"  [OK] Bob ne peut plus s'authentifier : {e}")

    step("6. Journal HMAC-SHA-256")
    for e in v.verify_journal(carol):
        print(f"  {e['seq']:>2} {e['actor']:6} {e['action']}")
    lines = v.journal_path.read_text().splitlines()
    forged = json.loads(lines[3]); forged["entry"]["actor"] = "carol"
    lines[3] = json.dumps(forged)
    v.journal_path.write_text("\n".join(lines) + "\n")
    expect_refusal("journal modifié (auteur d'une entrée changé)", lambda: v.verify_journal(carol))

    shutil.rmtree(tmp)
    print("\nDémonstration terminée. Attaques : python attacks/attaque_nonce_fixe.py, "
          "attaque_random.py, attaque_revocation.py")


if __name__ == "__main__":
    main()
