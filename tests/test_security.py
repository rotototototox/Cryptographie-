"""Tests automatiques des propriétés de sécurité du coffre (pytest).

    python -m pytest -q
"""

import base64
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vault import Vault, VaultError, crypto_utils as cu  # noqa: E402
from vault.keystore import load_identity  # noqa: E402

PW = b"mot-de-passe-de-test"


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    """Coffre de référence alice/bob/carol, copié pour chaque test (RSA est lent)."""
    d = tmp_path_factory.mktemp("base")
    v = Vault.init(d / "vault", d / "ks", "alice", PW)
    a = v.unlock("alice", PW)
    for n in ("bob", "carol"):
        v.add_member(a, Vault.create_identity(d / "ks", n, PW))
    v.add_file(a, "doc.txt", b"contenu confidentiel de demonstration")
    return d


@pytest.fixture
def env(base, tmp_path):
    shutil.copytree(base, tmp_path / "c")
    v = Vault(tmp_path / "c" / "vault", tmp_path / "c" / "ks")
    return v, {n: v.unlock(n, PW) for n in ("alice", "bob", "carol")}


def _rec_path(v, name="doc.txt", version=1):
    return v._file_dir(name) / f"v{version:04d}.json"


def _edit(path, fn):
    rec = json.loads(path.read_text())
    fn(rec)
    path.write_text(json.dumps(rec))


# --- Paramètres cryptographiques -------------------------------------------

def test_parametres(env):
    v, ids = env
    assert ids["alice"].enc_key.key_size >= 2048
    assert ids["alice"].enc_pub_pem != ids["alice"].sig_pub_pem      # paires distinctes
    rec = json.loads(_rec_path(v).read_text())
    assert len(cu.b64d(rec["nonce"])) == 12
    data, key = v._decrypt_record(ids["bob"], rec, "doc.txt")
    assert len(key) == 32                                              # AES-256


def test_cle_privee_chiffree_et_mot_de_passe(env):
    v, _ = env
    pem = (v.keystore / "alice" / "enc_private.pem").read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in pem
    with pytest.raises(PermissionError):
        load_identity(v.keystore, "alice", b"mauvais-mot-de-passe")


# --- Confidentialité et contrôle d'accès -----------------------------------

def test_lecture_et_acces_restreint(env):
    v, ids = env
    assert v.read_file(ids["carol"], "doc.txt")[0].startswith(b"contenu")
    v.add_file(ids["alice"], "prive.txt", b"secret", ["bob"])
    assert [f.filename for f in v.list_files(ids["carol"])] == ["doc.txt"]
    with pytest.raises(VaultError):
        v.read_file(ids["carol"], "prive.txt")


def test_nonces_et_cles_jamais_reutilises(env):
    v, ids = env
    for i in range(20):
        v.add_file(ids["alice"], "doc.txt", b"meme contenu")
    nonces, keys = set(), set()
    for p in v._versions("doc.txt"):
        rec = json.loads(p.read_text())
        nonces.add(rec["nonce"])
        keys.add(v._decrypt_record(ids["alice"], rec, "doc.txt")[1])
    assert len(nonces) == len(keys) == 21


# --- Intégrité et authenticité ----------------------------------------------

def test_chiffre_modifie_refuse(env):
    v, ids = env
    def flip(r):
        ct = bytearray(base64.b64decode(r["ciphertext"])); ct[0] ^= 1
        r["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    _edit(_rec_path(v), flip)
    with pytest.raises(VaultError):
        v.read_file(ids["bob"], "doc.txt")


def test_aad_nom_de_fichier(env):
    """Même si la signature était contournée, GCM refuse un autre nom (AAD)."""
    v, ids = env
    rec = json.loads(_rec_path(v).read_text())
    with pytest.raises(VaultError, match="AES-GCM"):
        v._decrypt_record(ids["bob"], rec, "autre_nom.txt")


def test_renommage_refuse(env):
    v, ids = env
    dst = v._file_dir("autre.txt"); dst.mkdir(parents=True)
    shutil.copy(_rec_path(v), dst / "v0001.json")
    with pytest.raises(VaultError):
        v.read_file(ids["bob"], "autre.txt")


@pytest.mark.parametrize("champ", ["signature", "wrapped_keys", "nonce", "author", "version"])
def test_champ_signe_modifie(env, champ):
    v, ids = env
    def mutate(r):
        if champ == "signature":
            r["signature"] = r["signature"][::-1]
        elif champ == "wrapped_keys":
            r["wrapped_keys"]["alice"] = r["wrapped_keys"]["bob"]
        elif champ == "nonce":
            r["nonce"] = cu.b64e(cu.new_nonce())
        elif champ == "author":
            r["author"] = "carol"
        else:
            r["version"] = 2
    _edit(_rec_path(v), mutate)
    with pytest.raises(VaultError):
        v.read_file(ids["alice"], "doc.txt", 1)


def test_intrus_ne_peut_pas_signer(env, tmp_path):
    """Un non-membre qui signe avec sa propre clé est refusé."""
    v, ids = env
    eve = cu.generate_rsa_key()
    _edit(_rec_path(v), lambda r: r.update(signed_by="eve"))
    rec = json.loads(_rec_path(v).read_text()); rec.pop("signature")
    rec["signature"] = cu.b64e(cu.sign(eve, v._signed_part(rec)))
    _rec_path(v).write_text(json.dumps(rec))
    with pytest.raises(VaultError, match="inconnu"):
        v.read_file(ids["bob"], "doc.txt")


# --- Annuaire ------------------------------------------------------------------

def test_annuaire_intrus_ajoute(env):
    v, _ = env
    last = sorted(v.registry_dir.glob("v*.json"))[-1]
    _edit(last, lambda r: r["body"]["members"].update(
        eve=dict(r["body"]["members"]["bob"])))
    with pytest.raises(VaultError):
        v.members()


def test_annuaire_retour_arriere(env):
    v, ids = env
    v.members("carol")
    sorted(v.registry_dir.glob("v*.json"))[-1].unlink()
    with pytest.raises(VaultError, match="retour arrière"):
        v.members("carol")


# --- Ajout et révocation ---------------------------------------------------------

def test_ajout_membre_donne_acces_aux_fichiers_existants(env):
    v, ids = env
    v.add_member(ids["alice"], Vault.create_identity(v.keystore, "dave", PW))
    dave = v.unlock("dave", PW)
    assert v.read_file(dave, "doc.txt")[0].startswith(b"contenu")


def test_revocation_rotation(env):
    v, ids = env
    old = json.loads(_rec_path(v).read_text())
    bob_old_key = cu.unwrap_key(ids["bob"].enc_key, cu.b64d(old["wrapped_keys"]["bob"]))
    v.revoke_member(ids["alice"], "bob")
    v.add_file(ids["carol"], "doc.txt", b"apres revocation")
    for p in v._versions("doc.txt")[1:]:
        rec = json.loads(p.read_text())
        assert "bob" not in rec["wrapped_keys"]
        with pytest.raises(InvalidTag):
            cu.aes_decrypt(bob_old_key, cu.b64d(rec["nonce"]), cu.b64d(rec["ciphertext"]), b"doc.txt")
    with pytest.raises(VaultError):
        v.unlock("bob", PW)
    assert v.read_file(ids["carol"], "doc.txt")[0] == b"apres revocation"


def test_revoque_ne_peut_plus_signer(env):
    v, ids = env
    bob = ids["bob"]
    v.revoke_member(ids["alice"], "bob")
    members = v.members()
    # Bob fabrique une version 3 signée avec sa clé : refusée
    rec = {"format": "vault-file-v1", "filename": "doc.txt", "version": 3, "author": "bob",
           "created_at": "x", "nonce": cu.b64e(cu.new_nonce()), "ciphertext": "AAAA",
           "wrapped_keys": {}}
    rec = v._sign_record(bob, rec)
    (v._file_dir("doc.txt") / "v0003.json").write_text(json.dumps(rec))
    with pytest.raises(VaultError, match="révoqué"):
        v._load_record("doc.txt", 3, members)


def test_revoque_ne_peut_pas_revenir(env):
    v, ids = env
    v.revoke_member(ids["alice"], "bob")
    last = sorted(v.registry_dir.glob("v*.json"))[-1]
    rec = json.loads(last.read_text())
    rec["body"]["members"]["bob"]["status"] = "active"
    rec["body"]["version"] += 1
    rec["body"]["updated_by"] = "carol"
    rec["signature"] = cu.b64e(cu.sign(ids["carol"].sig_key, cu.canonical(rec["body"])))
    (v.registry_dir / f"v{rec['body']['version']:04d}.json").write_text(json.dumps(rec))
    with pytest.raises(VaultError, match="révoqué"):
        v.members()


# --- Journal ---------------------------------------------------------------------------

def test_journal_modification_detectee(env):
    v, ids = env
    assert len(v.verify_journal(ids["bob"])) >= 4
    lines = v.journal_path.read_text().splitlines()
    rec = json.loads(lines[1]); rec["entry"]["actor"] = "bob"; lines[1] = json.dumps(rec)
    v.journal_path.write_text("\n".join(lines) + "\n")
    with pytest.raises(VaultError):
        v.verify_journal(ids["bob"])


def test_journal_suppression_detectee(env):
    v, ids = env
    lines = v.journal_path.read_text().splitlines()
    del lines[1]
    v.journal_path.write_text("\n".join(lines) + "\n")
    with pytest.raises(VaultError):
        v.verify_journal(ids["alice"])


def test_cle_hmac_pas_en_clair_et_tournee(env):
    v, ids = env
    k1, kv1 = v._hmac_key(ids["alice"])
    assert cu.b64e(k1) not in v.hmac_path.read_text()
    v.revoke_member(ids["alice"], "bob")
    k2, kv2 = v._hmac_key(ids["alice"])
    assert k2 != k1 and kv2 == kv1 + 1
    assert "bob" not in json.loads(v.hmac_path.read_text())["body"]["wrapped"]
    v.verify_journal(ids["carol"])


def test_cle_hmac_remplacee_par_intrus(env):
    v, ids = env
    eve = cu.generate_rsa_key()
    rec = json.loads(v.hmac_path.read_text())
    rec["signature"] = cu.b64e(cu.sign(eve, cu.canonical(rec["body"])))
    v.hmac_path.write_text(json.dumps(rec))
    with pytest.raises(VaultError):
        v.verify_journal(ids["alice"])


# --- Attaques : la version corrigée résiste --------------------------------------------

@pytest.mark.parametrize("script", ["attaque_nonce_fixe", "attaque_random", "attaque_revocation"])
def test_scripts_attaque(script):
    r = subprocess.run([sys.executable, str(ROOT / "attacks" / f"{script}.py")],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr
