# Coffre-fort de fichiers partagé — Projet de cryptographie appliquée (ECE 2026, sujet 2)

Application Python en ligne de commande qui chiffre des fichiers déposés dans un
dossier partagé, n'en donne l'accès qu'aux membres autorisés, signe chaque version,
gère l'ajout et la révocation de membres avec rotation des clés, et tient un journal
des opérations protégé par HMAC-SHA-256.

Niveau réalisé : **socle + niveau confirmé** (binôme).
Le document de justification est dans [`docs/justification.pdf`](docs/justification.pdf)
(source : [`docs/justification.md`](docs/justification.md)).

## Installation

Python 3.10 ou plus récent.

```bash
git clone <url-du-depot> && cd Cryptographie-
python -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

## Démonstration rapide (soutenance)

```bash
python demo.py                          # scénario complet, falsifications, révocation, journal
python attacks/attaque_nonce_fixe.py    # nonce fixe : attaque puis parade
python attacks/attaque_random.py        # clés tirées avec random : attaque puis parade
python attacks/attaque_revocation.py    # révocation oubliée : attaque puis parade
python -m pytest -q                     # 26 tests des propriétés de sécurité
```

Tout se déroule dans des dossiers temporaires, avec des données fictives.

## Utilisation de la ligne de commande

Par défaut, le coffre partagé est `./demo_vault` et le trousseau local des clés privées
`./demo_keystore` (options `--vault` et `--keystore`, ou variables `VAULT_DIR` et
`VAULT_KEYSTORE`). Le mot de passe est demandé de façon masquée.

```bash
# Alice crée le coffre (elle en devient la fondatrice)
python -m vault init --name alice

# Bob crée ses clés et transmet sa carte publique (bob.card.json) à Alice
python -m vault create-identity --name bob --out bob.card.json
# Alice compare les empreintes de vive voix avec Bob, puis l'ajoute
python -m vault add-member --as alice --card bob.card.json

# Dépôt d'un fichier (nouvelle version s'il existe déjà), pour tous ou certains membres
python -m vault add --as alice rapport.txt
python -m vault add --as alice salaires.csv --to bob

# Consultation
python -m vault list --as bob
python -m vault read --as bob rapport.txt --out rapport_dechiffre.txt
python -m vault history --as bob rapport.txt
python -m vault members

# Révocation : rotation des clés des fichiers concernés et de la clé du journal
python -m vault revoke --as alice bob

# Vérification du journal
python -m vault verify-log --as alice
```

Pour un script de démonstration seulement, le mot de passe peut être fourni par la
variable d'environnement `VAULT_PASSWORD` (jamais en argument de commande).

## Organisation du code

| Chemin | Rôle |
|---|---|
| `vault/crypto_utils.py` | Paramètres et appels à `cryptography` : RSA-OAEP, RSA-PSS, AES-GCM, HMAC, encodage déterministe |
| `vault/keystore.py` | Création et déverrouillage des deux paires RSA d'un membre (clés privées chiffrées par mot de passe) |
| `vault/core.py` | Le coffre : annuaire signé, dépôt, lecture, liste, ajout, révocation, rotation |
| `vault/journal.py` | Journal chaîné protégé par HMAC-SHA-256 |
| `vault/cli.py` | Ligne de commande |
| `attacks/` | Version volontairement vulnérable et trois scripts d'attaque avec leur parade |
| `tests/test_security.py` | Tests automatiques des propriétés de sécurité |
| `demo.py` | Démonstration guidée pour la soutenance |

## Sécurité du dépôt

Aucune clé privée, aucun mot de passe réel et aucune donnée personnelle réelle ne
sont versionnés : `.gitignore` exclut les trousseaux, les coffres de démonstration et
les fichiers `*.pem`. Les mots de passe présents dans `demo.py`, `attacks/` et `tests/`
sont des valeurs de démonstration.

## Auteurs et sources

Lucas Leblanc — voir la répartition du travail dans le document de justification.

Documentation utilisée : documentation de la bibliothèque
[`cryptography`](https://cryptography.io/en/latest/) (AESGCM, RSA, sérialisation,
HMAC), NIST SP 800-38D (GCM), RFC 8017 (PKCS #1 : OAEP et PSS), supports du module.
Un assistant d'IA (Claude, Anthropic) a été utilisé pour l'aide à l'écriture du code et
du document ; ce point est détaillé dans le document de justification.
