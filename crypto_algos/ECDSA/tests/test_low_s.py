# test_low_s.py
# Malléabilité de (r, s) et contre-mesure low-s.

from crypto_algos.ECDSA.secp256k1 import n
from crypto_algos.ECDSA.signature_ecdsa import keygen, sign, verify


MESSAGE = "Alice envoie 5 pièces à Bob"


def test_sign_produit_toujours_low_s():
    for i in range(20):
        d, _ = keygen()
        _, s = sign(d, "message " + str(i))
        assert s <= n // 2


def test_signature_originale_acceptee():
    d, Q = keygen()
    assert verify(Q, MESSAGE, sign(d, MESSAGE))


def test_signature_modifiee_valide_sans_la_regle_low_s():
    d, Q = keygen()
    r, s = sign(d, MESSAGE)
    assert verify(Q, MESSAGE, (r, n - s), exiger_low_s=False)


def test_signature_modifiee_rejetee_avec_low_s():
    d, Q = keygen()
    r, s = sign(d, MESSAGE)
    assert not verify(Q, MESSAGE, (r, n - s))
