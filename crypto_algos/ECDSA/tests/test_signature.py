# test_signature.py
# Tests de la génération de clés, de la signature et de la vérification.

import pytest

from crypto_algos.ECDSA.secp256k1 import n, G, est_sur_courbe, multiplication_scalaire
from crypto_algos.ECDSA.signature_ecdsa import keygen, sign, verify

MESSAGE = "Alice envoie 5 pièces à Bob"


@pytest.fixture
def cles():
    """Fournit une paire de clés neuve à chaque test."""
    return keygen()


def test_cles_correctes(cles):
    d, Q = cles
    assert 1 <= d < n
    assert est_sur_courbe(Q) and Q == multiplication_scalaire(d, G)


def test_signature_valide_acceptee(cles):
    d, Q = cles
    assert verify(Q, MESSAGE, sign(d, MESSAGE))


def test_message_modifie_rejete(cles):
    d, Q = cles
    assert not verify(Q, "Alice envoie 500 pièces à Bob", sign(d, MESSAGE))


def test_mauvaise_cle_publique_rejetee(cles):
    d, Q = cles
    _, Q2 = keygen()
    assert not verify(Q2, MESSAGE, sign(d, MESSAGE))


def test_signature_modifiee_rejetee(cles):
    d, Q = cles
    r, s = sign(d, MESSAGE)
    assert not verify(Q, MESSAGE, (r, (s + 1) % n))
    assert not verify(Q, MESSAGE, (0, s))
    assert not verify(Q, MESSAGE, (r, 0))


@pytest.mark.parametrize("i", range(20))
def test_signatures_aleatoires_valides(i):
    d, Q = keygen()
    message = "message numéro " + str(i)
    assert verify(Q, message, sign(d, message))


def test_nonce_impose_donne_le_bon_r(cles):
    d, Q = cles
    k = 123456789
    r, s = sign(d, MESSAGE, k)
    assert r == multiplication_scalaire(k, G)[0] % n
    assert verify(Q, MESSAGE, (r, s))
