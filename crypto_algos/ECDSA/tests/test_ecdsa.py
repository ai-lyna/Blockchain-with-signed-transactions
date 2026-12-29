# test_ecdsa.py
# Tests de la courbe secp256k1 et de l'arithmétique modulaire.

from crypto_algos.ECDSA.modulaire import inverse_modulaire
from crypto_algos.ECDSA.secp256k1 import p, n, G, est_sur_courbe, addition_points, multiplication_scalaire


def test_inverse_modulaire():
    assert (inverse_modulaire(7, p) * 7) % p == 1


def test_g_sur_la_courbe():
    assert est_sur_courbe(G)


def test_doublement_egal_multiplication_par_2():
    assert addition_points(G, G) == multiplication_scalaire(2, G)


def test_valeur_connue_de_2g():
    x2G = 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
    assert multiplication_scalaire(2, G)[0] == x2G


def test_n_fois_g_est_le_point_a_linfini():
    assert multiplication_scalaire(n, G) is None


def test_n_moins_1_fois_g_est_l_oppose_de_g():
    x, y = G
    assert multiplication_scalaire(n - 1, G) == (x, (-y) % p)


def test_resultat_sur_la_courbe():
    assert est_sur_courbe(multiplication_scalaire(123456789, G))
