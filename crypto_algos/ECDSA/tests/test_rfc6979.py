# test_rfc6979.py
# Tests du nonce déterministe RFC 6979.

import hashlib

from crypto_algos.ECDSA.rfc6979 import rfc6979_k
from crypto_algos.ECDSA.secp256k1 import n
from crypto_algos.ECDSA.signature_ecdsa import keygen, sign, verify, hacher_message

MESSAGE = "Alice envoie 5 pièces à Bob"


def test_vecteur_officiel_de_la_rfc():
    # RFC 6979, annexe A.2.5 : courbe P-256, SHA-256, message "sample"
    n_p256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    x_p256 = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    e = int.from_bytes(hashlib.sha256(b"sample").digest(), "big")
    k_attendu = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
    assert rfc6979_k(x_p256, e, n_p256) == k_attendu


def test_nonce_deterministe():
    d, _ = keygen()
    e = hacher_message("message A")
    assert rfc6979_k(d, e, n) == rfc6979_k(d, e, n)


def test_nonces_differents_pour_des_messages_differents():
    d, _ = keygen()
    assert rfc6979_k(d, hacher_message("message A"), n) != rfc6979_k(d, hacher_message("message B"), n)


def test_nonces_differents_pour_des_cles_differentes():
    d1, _ = keygen()
    d2, _ = keygen()
    e = hacher_message("message A")
    assert rfc6979_k(d1, e, n) != rfc6979_k(d2, e, n)


def test_k_dans_l_intervalle():
    for i in range(20):
        d, _ = keygen()
        assert 1 <= rfc6979_k(d, hacher_message("m" + str(i)), n) < n


def test_signature_deterministe_et_valide():
    d, Q = keygen()
    sig1 = sign(d, MESSAGE)
    sig2 = sign(d, MESSAGE)
    assert sig1 == sig2 and verify(Q, MESSAGE, sig1)
