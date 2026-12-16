"""Primitives cryptographiques du coffre-fort.

Toutes les opérations réelles passent par la bibliothèque `cryptography` :
aucun algorithme n'est réimplémenté ici. Ce module ne fait que fixer les
paramètres exigés par le sujet et fournir des fonctions simples à relire.

Paramètres retenus (voir docs/justification.md) :
- RSA 3072 bits (>= 2048 exigé), e = 65537 ;
- RSA-OAEP avec SHA-256 et MGF1(SHA-256) pour chiffrer une clé AES de 32 octets ;
- RSA-PSS avec SHA-256, MGF1(SHA-256) et sel PSS.MAX_LENGTH pour signer ;
- AES-GCM avec clé de 256 bits et nonce de 12 octets issu de os.urandom ;
- HMAC-SHA-256 pour le journal.
"""

from __future__ import annotations

import base64
import json
import os

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RSA_BITS = 3072          # au-dessus du minimum de 2048 bits (niveau ~128 bits)
AES_KEY_BITS = 256
NONCE_SIZE = 12          # 96 bits : taille recommandée pour GCM (NIST SP 800-38D)
HMAC_KEY_SIZE = 32

# --------------------------------------------------------------------------
# Encodage déterministe (encadré « Signer plusieurs champs » du sujet)
# --------------------------------------------------------------------------

def b64e(data: bytes) -> str:
    """Encode des octets en base64 (texte ASCII) pour les stocker en JSON."""
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    """Décode du base64 strict (refuse les caractères parasites)."""
    return base64.b64decode(text.encode("ascii"), validate=True)


def canonical(data: dict) -> bytes:
    """Représentation déterministe : mêmes champs => mêmes octets.

    Les valeurs binaires doivent déjà être en base64. sort_keys=True fixe
    l'ordre des clés ; separators supprime les espaces variables.
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


# --------------------------------------------------------------------------
# RSA : génération, sérialisation, protection par mot de passe
# --------------------------------------------------------------------------

def generate_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)


def private_key_to_pem(key: rsa.RSAPrivateKey, password: bytes) -> bytes:
    """Sérialise une clé privée chiffrée par mot de passe.

    BestAvailableEncryption est « la fonction de protection fournie par
    cryptography » : PKCS#8 chiffré (dérivation de clé à partir du mot de
    passe + chiffrement symétrique, choisis par la bibliothèque).
    """
    if not password:
        raise ValueError("un mot de passe non vide est obligatoire")
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )


def load_private_key(pem: bytes, password: bytes) -> rsa.RSAPrivateKey:
    """Charge une clé privée ; lève ValueError/TypeError si mauvais mot de passe."""
    key = serialization.load_pem_private_key(pem, password=password)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("clé privée RSA attendue")
    return key


def public_key_to_pem(key: rsa.RSAPublicKey) -> str:
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def load_public_key(pem: str) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("clé publique RSA >= 2048 bits attendue")
    return key


# --------------------------------------------------------------------------
# RSA-OAEP : chiffrement d'une petite clé symétrique uniquement
# --------------------------------------------------------------------------

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)


def wrap_key(public_key: rsa.RSAPublicKey, sym_key: bytes) -> bytes:
    """Chiffre une clé AES/HMAC (32 octets) pour un membre."""
    assert len(sym_key) == 32, "OAEP ne sert qu'à chiffrer une clé de 32 octets"
    return public_key.encrypt(sym_key, _OAEP)


def unwrap_key(private_key: rsa.RSAPrivateKey, wrapped: bytes) -> bytes:
    return private_key.decrypt(wrapped, _OAEP)


# --------------------------------------------------------------------------
# RSA-PSS : signatures
# --------------------------------------------------------------------------

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                   salt_length=padding.PSS.MAX_LENGTH)


def sign(private_key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    return private_key.sign(message, _PSS, hashes.SHA256())


def verify(public_key: rsa.RSAPublicKey, signature: bytes, message: bytes) -> None:
    """Lève cryptography.exceptions.InvalidSignature si la signature est fausse."""
    public_key.verify(signature, message, _PSS, hashes.SHA256())


# --------------------------------------------------------------------------
# AES-GCM
# --------------------------------------------------------------------------

def new_aes_key() -> bytes:
    """Clé AES-256 fraîche (générateur cryptographique du système)."""
    return AESGCM.generate_key(bit_length=AES_KEY_BITS)


def new_nonce() -> bytes:
    """Nonce de 12 octets tiré de os.urandom (jamais random)."""
    return os.urandom(NONCE_SIZE)


def aes_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Renvoie chiffré || tag (16 octets). L'AAD est authentifiée, pas chiffrée."""
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Lève cryptography.exceptions.InvalidTag si chiffré, nonce ou AAD modifiés."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


# --------------------------------------------------------------------------
# HMAC-SHA-256
# --------------------------------------------------------------------------

def new_hmac_key() -> bytes:
    return os.urandom(HMAC_KEY_SIZE)


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(message)
    return h.finalize()


def hmac_verify(key: bytes, message: bytes, tag: bytes) -> None:
    """Comparaison en temps constant ; lève InvalidSignature si différent."""
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(message)
    h.verify(tag)
