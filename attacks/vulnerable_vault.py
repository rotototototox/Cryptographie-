"""VERSION VOLONTAIREMENT VULNÉRABLE — à n'utiliser que pour les démonstrations.

Ce mini-coffre reprend la logique du vrai (AES-GCM + RSA-OAEP), mais avec
trois erreurs classiques activables séparément :

- fixed_nonce        : le nonce vaut toujours 12 octets nuls ET la clé d'un
                       fichier est réutilisée d'une version à l'autre ;
- insecure_random    : clé et nonce tirés avec le module `random`, initialisé
                       avec l'heure (graine prévisible) ;
- forget_revocation  : la révocation retire seulement le membre de la liste,
                       sans rotation de la clé du fichier.

Les signatures et le journal sont omis : ils ne changent rien aux attaques.
"""

from __future__ import annotations

import os
import random
import time

from vault import crypto_utils as cu


class VulnerableVault:
    def __init__(self, fixed_nonce=False, insecure_random=False, forget_revocation=False):
        self.fixed_nonce = fixed_nonce
        self.insecure_random = insecure_random
        self.forget_revocation = forget_revocation
        self.members = {}          # nom -> clé publique de chiffrement
        self.file_keys = {}        # ERREUR possible : une clé par fichier, réutilisée
        self.records = {}          # nom -> liste de versions (ce qui est dans le dossier partagé)

    def add_member(self, name, enc_pub):
        self.members[name] = enc_pub

    def revoke(self, name):
        del self.members[name]
        if not self.forget_revocation:
            # Correction minimale : nouvelle clé pour les prochaines versions.
            self.file_keys.clear()

    def _key_and_nonce(self, filename):
        if self.insecure_random:
            # ERREUR : `random` est un Mersenne Twister, non cryptographique,
            # et la graine (l'heure en secondes) se devine facilement.
            seed = int(time.time())
            rng = random.Random(seed)
            return rng.randbytes(32), rng.randbytes(12)
        if self.fixed_nonce or self.forget_revocation:
            # ERREUR : on garde la même clé pour toutes les versions du fichier.
            key = self.file_keys.setdefault(filename, cu.new_aes_key())
        else:
            key = cu.new_aes_key()
        nonce = b"\x00" * 12 if self.fixed_nonce else os.urandom(12)
        return key, nonce

    def add_file(self, filename, data: bytes):
        key, nonce = self._key_and_nonce(filename)
        rec = {
            "filename": filename,
            "created_at": int(time.time()),
            "nonce": nonce,
            "ciphertext": cu.aes_encrypt(key, nonce, data, filename.encode()),
            "wrapped": {m: cu.wrap_key(pub, key) for m, pub in self.members.items()},
        }
        self.records.setdefault(filename, []).append(rec)
        return rec

    def read_file(self, name, enc_priv, filename, version=-1):
        rec = self.records[filename][version]
        key = cu.unwrap_key(enc_priv, rec["wrapped"][name])
        return cu.aes_decrypt(key, rec["nonce"], rec["ciphertext"], filename.encode()), key
