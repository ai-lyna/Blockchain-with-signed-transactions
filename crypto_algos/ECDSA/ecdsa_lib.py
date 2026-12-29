# ecdsa_lib.py
# ECDSA (secp256k1, SHA-256) réalisé avec une bibliothèque existante : python-ecdsa.
# Ce module sert de référence pour la comparaison avec notre implémentation from scratch.
# Il utilise les mêmes types que notre code : clé privée d (entier), clé publique Q = (x, y),
# signature (r, s).

import hashlib

from ecdsa import SigningKey, VerifyingKey, SECP256k1
from ecdsa.util import sigencode_string, sigdecode_string

N = SECP256k1.order  # ordre de la courbe secp256k1


def _en_octets(message):
    """Accepte un texte ou des octets, comme notre implémentation."""
    return message.encode("utf-8") if isinstance(message, str) else message


def _cle_signature(d):
    """Construit l'objet clé privée de la bibliothèque à partir de l'entier d."""
    return SigningKey.from_secret_exponent(d, curve=SECP256k1, hashfunc=hashlib.sha256)


def generate_keypair():
    """Génère une paire de clés (d, Q) avec la bibliothèque."""
    cle = SigningKey.generate(curve=SECP256k1, hashfunc=hashlib.sha256)
    d = cle.privkey.secret_multiplier
    return d, public_from_private(d)


def public_from_private(d):
    """Calcule la clé publique Q = d*G avec la bibliothèque."""
    point = _cle_signature(d).get_verifying_key().pubkey.point
    return (int(point.x()), int(point.y()))


def sign(d, message):
    """Signe avec la bibliothèque (nonce déterministe RFC 6979).
    La signature est ramenée à la forme low-s, comme dans notre implémentation."""
    brut = _cle_signature(d).sign_deterministic(
        _en_octets(message), hashfunc=hashlib.sha256, sigencode=sigencode_string)
    r, s = sigdecode_string(brut, N)
    if s > N // 2:
        s = N - s
    return (r, s)


def verify(Q, message, signature):
    """Vérifie une signature (r, s) avec la bibliothèque."""
    x, y = Q
    cle = VerifyingKey.from_string(
        x.to_bytes(32, "big") + y.to_bytes(32, "big"),
        curve=SECP256k1, hashfunc=hashlib.sha256)
    r, s = signature
    try:
        return cle.verify(sigencode_string(r, s, N), _en_octets(message),
                          hashfunc=hashlib.sha256, sigdecode=sigdecode_string)
    except Exception:
        return False