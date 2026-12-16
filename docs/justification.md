---
title: "Projet de cryptographie appliquée : coffre-fort de fichiers partagé"
subtitle: "ECE 2026, sujet 2 (socle et niveau confirmé)"
author: "Lucas Leblanc"
date: "Décembre 2026"
lang: fr
---

# 1. Le problème

On part d'une petite équipe qui range des fichiers sensibles dans un dossier partagé
(un partage réseau, un drive, une clé USB qui circule). On veut que seuls les membres
autorisés puissent lire les fichiers, qu'on s'aperçoive si quelqu'un les modifie, et
qu'une personne qui quitte l'équipe ne puisse plus lire ce qui est ajouté après son
départ.

On a choisi de considérer le dossier partagé comme non fiable. Quelqu'un d'extérieur
(on l'appelle Ève) peut y lire, copier, modifier ou supprimer des fichiers. Un ancien
membre (Bob, une fois révoqué) garde ses clés privées et tout ce qu'il avait copié. Par
contre on fait confiance au poste de chaque membre et à son mot de passe, et on suppose
que les empreintes de clés sont comparées de vive voix quand on ajoute quelqu'un.

# 2. Architecture

C'est une application en ligne de commande (`python -m vault`). Toutes les opérations
cryptographiques passent par la bibliothèque `cryptography`, on n'a recodé aucun
algorithme. Le code est découpé en cinq fichiers dans `vault/` : `crypto_utils.py`
regroupe les paramètres (OAEP, PSS, AES-GCM, HMAC), `keystore.py` gère les clés privées,
`core.py` contient le coffre lui-même, `journal.py` le journal et `cli.py` la ligne de
commande. Les scripts d'attaque sont dans `attacks/` et les tests dans `tests/`.

Dans le dossier partagé on trouve :

- `registry/` : les versions successives de l'annuaire des membres, chacune signée ;
- `files/` : un sous-dossier par fichier, avec une version chiffrée et signée par fichier JSON ;
- `hmac_key.json` : la clé du journal, chiffrée pour chaque membre ;
- `journal.jsonl` : le journal des opérations.

Le sous-dossier d'un fichier porte le hash SHA-256 de son nom plutôt que le nom
lui-même. Comme ça, un nom du genre `../../x` ne peut pas faire écrire en dehors du
coffre.

Les clés privées ne sont jamais dans le dossier partagé. Chaque membre a un trousseau
local avec ses deux clés privées chiffrées par mot de passe, plus un petit fichier
`trust.json` qui sert d'ancre de confiance (voir partie 5).

**Déposer un fichier.** On génère une clé AES-256 neuve et un nonce de 12 octets, on
chiffre le contenu avec AES-GCM en mettant le nom du fichier en AAD, puis on chiffre la
clé AES avec RSA-OAEP pour chaque membre autorisé. On met tout ça dans un JSON (nom,
version, auteur, date, nonce, chiffré, clés chiffrées par membre) et l'auteur signe le
tout avec RSA-PSS. Pour que la signature soit reproductible, on signe
`json.dumps(..., sort_keys=True)` avec les valeurs binaires en base64, comme demandé
dans le sujet.

**Lire un fichier.** On vérifie d'abord l'annuaire, puis que le nom et le numéro de
version dans le JSON correspondent bien à ce qu'on a demandé, puis que le signataire
est un membre actif et que sa signature est bonne. C'est seulement après qu'on
déchiffre la clé AES avec sa clé privée et le fichier avec AES-GCM, en redonnant le nom
demandé comme AAD. Dès qu'un contrôle échoue, le coffre refuse : on ne rend jamais un
contenu qui n'a pas été vérifié.

# 3. Choix cryptographiques

| Usage | Ce qu'on utilise | Pourquoi |
|---|---|---|
| Chiffrer les fichiers | AES-256-GCM, nonce aléatoire de 12 octets | Chiffrement authentifié, donc on a confidentialité et intégrité d'un coup. 12 octets est la taille conseillée pour GCM. |
| Éviter la réutilisation du nonce | Une nouvelle clé AES à chaque version | Si chaque clé ne chiffre qu'un seul fichier, le couple (clé, nonce) ne peut pas revenir, même si deux nonces tombaient pareil. Ça simplifie aussi la révocation. |
| AAD | Le nom du fichier | Le nom reste lisible mais il est authentifié : si on renomme, le déchiffrement échoue. |
| Transmettre la clé AES | RSA-OAEP 3072 bits, SHA-256 et MGF1-SHA-256 | OAEP ne sert qu'à chiffrer la clé de 32 octets. On a pris 3072 bits plutôt que 2048 pour être autour de 128 bits de sécurité. |
| Signer | RSA-PSS, SHA-256, MGF1-SHA-256, sel `MAX_LENGTH` | Les paramètres imposés par le sujet ; PSS est recommandé à la place de PKCS#1 v1.5. |
| Clés des membres | Une paire pour chiffrer, une autre pour signer | On ne mélange pas les usages. Le coffre refuse même une carte où les deux clés publiques sont identiques. |
| Protéger les clés privées | `BestAvailableEncryption`, format PKCS#8 | C'est la fonction de `cryptography` demandée dans le sujet. On impose 8 caractères minimum pour le mot de passe. |
| Aléa | `AESGCM.generate_key` et `os.urandom` | Générateur cryptographique du système. `random` n'apparaît que dans la version vulnérable. |
| Journal | HMAC-SHA-256 chaîné | Voir partie 6. |

On signe tous les champs, y compris la liste des clés chiffrées et les identifiants des
membres. Sinon quelqu'un pourrait retirer un membre de la liste ou échanger les clés
chiffrées de deux membres sans que la signature le voie.

# 4. Ce qui est secret et ce qui ne l'est pas

| Élément | Secret ? | Où il est |
|---|---|---|
| Clés privées RSA | Oui | Trousseau local, chiffrées par mot de passe |
| Mot de passe | Oui | Nulle part, il est tapé de façon masquée |
| Clé AES d'une version | Oui | Jamais en clair sur le disque, chiffrée pour chaque membre autorisé |
| Clé HMAC | Oui, partagée entre membres actifs | `hmac_key.json`, chiffrée et signée |
| Contenu des fichiers | Oui | Chiffré dans `files/` |
| Clés publiques et empreintes | Non | Carte du membre puis annuaire |
| Nonce, chiffré, tag, signatures | Non | Dans le JSON de chaque version |
| Nom, auteur, dates, liste des autorisés | Non, mais authentifié | JSON signé, nom en AAD |
| Journal | Non, mais authentifié | `journal.jsonl` |

On a fait exprès de ne pas mettre le hash du contenu en clair dans le journal : comme
le journal est lisible par tout le monde, ça permettrait de vérifier si un fichier
contient un texte qu'on devine.

# 5. Les membres

**L'annuaire.** Au début on avait juste un fichier JSON avec la liste des membres. On
s'est rendu compte que n'importe qui pouvant écrire dans le dossier pouvait s'y
ajouter, et recevoir ensuite les clés de tous les nouveaux fichiers. Maintenant
l'annuaire est une suite de versions signées. La première est signée par le fondateur,
et chaque version suivante doit être signée par quelqu'un qui était membre actif dans
la précédente. Les clés d'un membre ne peuvent pas changer et un membre révoqué ne peut
pas redevenir actif. Chaque membre garde en local l'empreinte du fondateur et le
dernier numéro de version qu'il a vu, ce qui bloque aussi le retour à une ancienne
version de l'annuaire.

**Ajouter un membre.** Le nouveau membre génère ses clés et envoie sa carte publique.
On compare les empreintes à l'oral, puis un membre existant publie une nouvelle
version de l'annuaire. Ensuite il reprend toutes les versions de fichiers qu'il peut
lire, chiffre leur clé AES pour le nouveau avec OAEP et re-signe la version. Il lui
chiffre aussi la clé HMAC.

**Révoquer un membre.** C'est la partie qui nous a pris le plus de temps. On procède
ainsi :

1. l'annuaire passe le membre en « revoked » ;
2. tous les fichiers dont la dernière version lui était accessible sont rechiffrés dans
   une nouvelle version, avec une nouvelle clé AES qui n'est chiffrée que pour les
   membres restants ;
3. les versions qu'il avait signées sont re-signées par la personne qui révoque, comme
   ça on peut refuser tout ce qui serait signé avec sa clé après coup (on l'a testé en
   lui faisant fabriquer une fausse version) ;
4. on crée une nouvelle clé HMAC et on recalcule tout le journal avec.

La révocation ne rend pas illisibles les anciennes versions que Bob avait déjà lues ou
copiées, et on ne voit pas comment on pourrait l'empêcher. Elle protège seulement ce
qui est chiffré après. Si la personne qui révoque n'a pas accès à un fichier, le
programme le lui signale pour qu'un autre membre fasse la rotation.

# 6. Le journal

Chaque entrée du journal contient un numéro, l'heure, l'auteur, l'action, quelques
détails, et le HMAC de l'entrée d'avant. On calcule un HMAC-SHA-256 sur chaque entrée.
Si on modifie une entrée, son HMAC ne correspond plus ; si on en supprime ou en insère
une au milieu, la numérotation et le chaînage cassent.

La clé HMAC n'est pas en clair dans le dossier, sinon la personne qui modifie le
journal pourrait recalculer les HMAC. Elle est chiffrée pour chaque membre. On a aussi
dû signer le fichier qui la contient : sans ça, un intrus pouvait générer sa propre clé
HMAC, la chiffrer pour tous les membres (leurs clés publiques sont publiques) et
réécrire le journal entier.

Il reste deux limites. D'abord, un membre qui a la clé HMAC peut réécrire tout le
journal proprement : le HMAC protège contre l'extérieur, pas contre un membre
malhonnête. Il faudrait que chaque entrée soit signée par son auteur. Ensuite, si on
supprime les dernières lignes du journal, ça ne se voit pas tant que personne n'a noté
combien il y en avait.

# 7. Les attaques

On a écrit une version volontairement vulnérable du coffre
(`attacks/vulnerable_vault.py`). Chaque script lance l'attaque sur cette version, puis
la même chose sur le vrai coffre.

**Nonce fixe** (`attaque_nonce_fixe.py`). Dans la version vulnérable, toutes les
versions d'un fichier sont chiffrées avec la même clé et un nonce rempli de zéros. GCM
fonctionne comme un chiffrement par flot (C = P xor flux), donc avec la même clé et le
même nonce on a C1 xor C2 = P1 xor P2. Ève, qui n'est pas membre mais connaît la
première version (par exemple un modèle de tableau envoyé à tout le monde), retrouve
la deuxième en faisant juste des XOR. Sur le vrai coffre, chaque version a sa propre
clé et un nonce aléatoire, et le même calcul ne donne que des octets aléatoires.

**Clés générées avec `random`** (`attaque_random.py`). Ici la version vulnérable fait
`random.seed(int(time.time()))`. L'heure de dépôt est visible dans le JSON, donc Ève
teste toutes les secondes sur une heure avant et après, soit 7201 graines. Le nonce,
stocké en clair, lui permet de reconnaître la bonne graine, et le tag GCM confirme. Ça
prend environ deux centièmes de seconde. Avec `os.urandom`, il n'y a pas de graine à
deviner et l'attaque ne trouve rien.

**Révocation oubliée** (`attaque_revocation.py`). Pendant qu'il est membre, Bob garde
de côté la clé AES d'un fichier. Dans la version vulnérable, la révocation l'enlève
juste de la liste, la clé du fichier reste la même, et Bob déchiffre la version
suivante avec sa vieille clé. Dans le vrai coffre, la clé change à la révocation et à
chaque version : sa vieille clé donne `InvalidTag`, et il n'y a plus de clé chiffrée à
son nom.

En plus, `demo.py` montre quatre modifications refusées : un bit du chiffré, la
signature, la liste des clés chiffrées et un renommage.

# 8. Tests

On a 26 tests pytest (`python -m pytest -q`). Ils vérifient les tailles de clés et de
nonce, que les deux paires sont différentes, qu'un mauvais mot de passe est refusé, que
les nonces et les clés ne se répètent pas sur 21 versions, que chaque champ modifié
fait échouer la lecture, les protections de l'annuaire, l'ajout et la révocation, le
journal, et que les trois attaques échouent sur la version corrigée.

# 9. Limites

- Les noms de fichiers, les dates, les auteurs, la taille approximative et la liste des
  membres autorisés sont visibles (authentifiés mais pas chiffrés).
- Quelqu'un qui peut écrire dans le dossier peut supprimer la dernière version d'un
  fichier. Les lecteurs voient alors la précédente, qui reste authentique. Le journal
  permet de s'en rendre compte mais le coffre ne le bloque pas.
- La première fois qu'un membre utilise le coffre, il fait confiance au fondateur qu'il
  trouve (principe « trust on first use »). Il faut vérifier l'empreinte affichée.
- Un membre peut évidemment faire fuiter ce qu'il lit, et réécrire le journal (partie 6).
- Rien n'empêche quelqu'un de supprimer tout le dossier, et il n'y a pas de gestion de
  deux écritures en même temps.
- La sécurité des clés privées dépend du mot de passe si le trousseau est volé. Le bonus
  avec Scrypt aurait permis de régler le coût de dérivation nous-mêmes, on ne l'a pas fait.
- RSA ne résisterait pas à un ordinateur quantique (algorithme de Shor). Quelqu'un qui
  copie le dossier aujourd'hui pourrait déchiffrer les clés AES plus tard. AES-256, lui,
  resterait correct.

# 10. Travail, sources et outils

Le projet a été réalisé par Lucas Leblanc.

Sources : la documentation de `cryptography` (pages AESGCM, RSA, sérialisation des
clés, HMAC), NIST SP 800-38D pour GCM, NIST SP 800-57 pour les tailles de clés, la
RFC 8017 pour OAEP et PSS, et les cours et TP du module.

Comme demandé dans les consignes, on signale qu'on s'est servi d'un assistant d'IA
(Claude, d'Anthropic) pour écrire le code, les tests et une partie de ce document.
Tout a été exécuté et vérifié (démonstration, attaques, tests).
