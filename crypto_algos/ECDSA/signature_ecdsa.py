# signature_ecdsa.py
# Schéma de signature ECDSA sur la courbe secp256k1 :
# génération de clés, signature (nonce déterministe RFC 6979, forme low-s)
# et vérification.

import hashlib
import secrets

from crypto_algos.ECDSA.modulaire import inverse_modulaire
from crypto_algos.ECDSA.secp256k1 import n, G, est_sur_courbe, addition_points, multiplication_scalaire
from crypto_algos.ECDSA.rfc6979 import rfc6979_k


def hacher_message(message):
    """Calcule e = SHA-256(message), converti en entier."""
    if isinstance(message, str):
        message = message.encode("utf-8")
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def nonce_aleatoire():
    """Tire un entier aléatoire dans [1, n-1] (utilisé pour la clé privée)."""
    return secrets.randbelow(n - 1) + 1


def keygen():
    """Génère la paire de clés : d (privée) et Q = d*G (publique)."""
    d = nonce_aleatoire()                  # clé privée aléatoire dans [1, n-1]
    Q = multiplication_scalaire(d, G)      # clé publique
    return d, Q


def sign(d, message, k=None):
    """Signe un message avec la clé privée d. Retourne la signature (r, s).
    Par défaut, le nonce k est déterministe (RFC 6979)."""
    e = hacher_message(message)            # empreinte du message

    # Choix du nonce : déterministe par défaut ; imposé seulement pour les tests et l'attaque
    if k is None:
        k = rfc6979_k(d, e, n)

    # Calcul du point k*G et de r
    point = multiplication_scalaire(k, G)
    r = point[0] % n
    if r == 0:
        raise ValueError("r nul : nonce invalide")

    # Calcul de s = k^(-1) * (e + r*d) mod n
    s = inverse_modulaire(k, n) * (e + r * d) % n
    if s == 0:
        raise ValueError("s nul : nonce invalide")

    # Normalisation low-s : on choisit la plus petite des deux valeurs s et n - s
    if s > n // 2:
        s = n - s

    return (r, s)


def verify(Q, message, signature, exiger_low_s=True):
    """Vérifie la signature (r, s) du message avec la clé publique Q.
    Si exiger_low_s est vrai, les signatures avec s > n/2 sont refusées."""
    r, s = signature

    # 1. Vérification des intervalles de r et s
    if not (1 <= r < n and 1 <= s < n):
        return False

    # 1 bis. Contre-mesure à la malléabilité : s doit être "petit" (low-s)
    if exiger_low_s and s > n // 2:
        return False

    # 2. Vérification de la clé publique
    if Q is None or not est_sur_courbe(Q):
        return False

    # 3. Calcul de l'empreinte et de l'inverse de s
    e = hacher_message(message)
    w = inverse_modulaire(s, n)

    # 4. Calcul de u1 et u2
    u1 = e * w % n
    u2 = r * w % n

    # 5. Calcul du point u1*G + u2*Q
    point = addition_points(multiplication_scalaire(u1, G),
                            multiplication_scalaire(u2, Q))
    if point is None:
        return False

    # 6. La signature est valide si x(point) mod n = r
    return point[0] % n == r
