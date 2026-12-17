# rfc6979.py
# Génération déterministe du nonce k pour ECDSA (RFC 6979, section 3.2).
# Principe : k est dérivé de la clé privée d et de l'empreinte du message
# à l'aide du générateur pseudo-aléatoire HMAC_DRBG (HMAC avec SHA-256).

import hmac
import hashlib


def _hmac(cle, donnees):
    """HMAC-SHA256 : retourne une empreinte de 32 octets."""
    return hmac.new(cle, donnees, hashlib.sha256).digest()


def rfc6979_k(d, e, n):
    """Calcule le nonce k à partir de la clé privée d, de l'empreinte e et de l'ordre n."""
    # Longueur en octets de n (32 octets pour un ordre de 256 bits)
    longueur = (n.bit_length() + 7) // 8

    # Conversion de la clé privée et de l'empreinte (réduite modulo n) en octets
    x = d.to_bytes(longueur, "big")
    h = (e % n).to_bytes(longueur, "big")

    # Initialisation des deux états internes V et K
    V = b"\x01" * 32
    K = b"\x00" * 32

    # Injection de la clé privée et de l'empreinte dans l'état (première passe)
    K = _hmac(K, V + b"\x00" + x + h)
    V = _hmac(K, V)

    # Injection de la clé privée et de l'empreinte dans l'état (seconde passe)
    K = _hmac(K, V + b"\x01" + x + h)
    V = _hmac(K, V)

    # Génération du candidat k ; on recommence s'il n'est pas dans [1, n-1]
    while True:
        V = _hmac(K, V)
        k = int.from_bytes(V, "big")
        if 1 <= k < n:
            return k
        K = _hmac(K, V + b"\x00")
        V = _hmac(K, V)