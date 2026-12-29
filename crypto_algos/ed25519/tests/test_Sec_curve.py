
import random
from unittest.mock import patch

import pytest

from ed25519.parameters import P, L, POINT_BASE, NEUTRE, SQRT_M1
from ed25519 import curvePoint_operation as cp
from ed25519.encoding_decoding import decode_point
from ed25519.curvePoint_operation import (
    is_on_curve, point_add, point_sub, point_negate, point_scalar_mult,
    point_mul_cofactor, is_small_order, is_in_prime_subgroup, is_neutral,
)
#fonction permet de preparer les donnees pour les tests de la courbe elliptique ed25519, en particulier pour les points de torsion et les operations sur les points de la courbe.
@pytest.fixture(scope="module")
def torsion_points():
    found = set()

    for y in range(2, 2000):
        encoded = y.to_bytes(32, "little")
        point = decode_point(encoded)

        if point is not None:
            torsion_point = point_scalar_mult(L, point)
            found.add(torsion_point)

        if len(found) == 8:
            break

    assert len(found) == 8, (
        f"On a trouvé seulement {len(found)} points de torsion sur 8."
    )

    return list(found)


B = POINT_BASE

INVALID_POINTS = [
    (P, 1), (1, P), (-1, 1), (1, -1), (1, 1), (0, 0), (2, 2),
    (1.5, 2), (0, "1"), (None, None), (False, True),
    (0,), (0, 1, 2), [0, 1], "invalid", 123, None, b"\x01" * 32,
]
ID = lambda p: repr(p)[:25]

UNARY = [point_negate, point_mul_cofactor, is_small_order, is_in_prime_subgroup, is_neutral]


def rand_point():
    return point_scalar_mult(random.randrange(1, L), B)


def order_of(pt):
    acc, n = pt, 1
    while acc != NEUTRE:
        acc = point_add(acc, pt)
        n += 1
        assert n <= 8
    return n


# --------------------------------------------------------- points invalides
@pytest.mark.parametrize("fn", UNARY, ids=lambda f: f.__name__)
@pytest.mark.parametrize("bad", INVALID_POINTS, ids=ID)
def test_unary_functions_reject_invalid_points(fn, bad):
    with pytest.raises(ValueError):
        fn(bad)


@pytest.mark.parametrize("fn", [point_add, point_sub], ids=lambda f: f.__name__)
@pytest.mark.parametrize("bad", INVALID_POINTS, ids=ID)
def test_binary_functions_reject_invalid_points_in_either_position(fn, bad):
    with pytest.raises(ValueError):
        fn(B, bad)
    with pytest.raises(ValueError):
        fn(bad, B)


@pytest.mark.parametrize("bad", INVALID_POINTS, ids=ID)
def test_scalar_mult_rejects_invalid_points(bad):
    with pytest.raises(ValueError):
        point_scalar_mult(1, bad)
    with pytest.raises(ValueError):
        point_scalar_mult(0, bad)      # même pour k = 0 : on valide avant de calculer


def test_is_on_curve_edge_cases():
    x, y = B
    assert is_on_curve((0, 1)) and is_on_curve((0, P - 1))
    assert is_on_curve((P - x, y)) and is_on_curve((x, P - y))    # signes opposés
    # coordonnées non réduites : même point mathématique, mais refusé
    for bad in [(x + P, y), (x, y + P), (x - P, y), (x, y - P)]:
        assert is_on_curve(bad) is False
    # des couples aléatoires ne sont (quasi) jamais sur la courbe
    rng = random.Random(1)
    assert not any(is_on_curve((rng.randrange(P), rng.randrange(P))) for _ in range(100))


def test_scalar_mult_rejects_bad_scalars():
    for k in (1.0, 2.5, "2", None, True, [1]):
        with pytest.raises(TypeError):
            point_scalar_mult(k, B)
    for k in (-1, -L, -(2 ** 300)):
        with pytest.raises(ValueError):
            point_scalar_mult(k, B)


# ------------------------------------------------------ lois de groupe
def test_group_laws_random_points():
    P1, P2, P3 = rand_point(), rand_point(), rand_point()
    assert point_add(P1, NEUTRE) == P1 == point_add(NEUTRE, P1)
    assert point_add(P1, P2) == point_add(P2, P1)
    assert point_add(point_add(P1, P2), P3) == point_add(P1, point_add(P2, P3))
    assert point_add(P1, point_negate(P1)) == NEUTRE
    assert point_sub(point_add(P1, P2), P2) == P1
    assert is_on_curve(point_add(P1, P2))
    assert point_negate(point_negate(P1)) == P1


def test_torsion_subgroup_structure(torsion_points):
    # Le groupe complet a 8*L points : il contient exactement 8 points de petit ordre.
    assert sorted(order_of(t) for t in torsion_points) == [1, 2, 4, 4, 8, 8, 8, 8]
    assert (0, P - 1) in torsion_points                         # ordre 2
    assert (SQRT_M1, 0) in torsion_points and (P - SQRT_M1, 0) in torsion_points   # ordre 4


def test_torsion_points_form_a_closed_group(torsion_points):
    S = set(torsion_points)
    for s in torsion_points:
        for t in torsion_points:
            r = point_add(s, t)
            assert r in S and r == point_add(t, s)
    q = rand_point()
    for s in torsion_points[:4]:
        for t in torsion_points[4:]:
            assert point_add(point_add(q, s), t) == point_add(q, point_add(s, t))


def test_small_order_and_subgroup_classification(torsion_points):
    for t in torsion_points:
        assert is_small_order(t)
        assert is_in_prime_subgroup(t) == (t == NEUTRE)   # L impair => L*t = neutre seulement si t = neutre
        assert is_neutral(t) == (t == NEUTRE)
    for _ in range(3):
        q = rand_point()
        assert is_in_prime_subgroup(q) and not is_small_order(q)


def test_mixed_order_points(torsion_points):
    """B + T (T de petit ordre) est sur la courbe mais HORS du sous-groupe d'ordre L.
    C'est le point que `verify` doit refuser pour A et R."""
    eight_B = point_mul_cofactor(B)
    for t in torsion_points:
        if t == NEUTRE:
            continue
        m = point_add(B, t)
        assert is_on_curve(m)
        assert not is_small_order(m)
        assert not is_in_prime_subgroup(m)
        assert point_mul_cofactor(m) == eight_B      # x8 efface la composante de torsion


def test_cofactor_multiplication_lands_in_prime_subgroup():
    checked = 0
    for y in range(2, 40):
        pt = decode_point(y.to_bytes(32, "little"))
        if pt is not None:
            assert is_in_prime_subgroup(point_mul_cofactor(pt))
            checked += 1
        if checked == 4:
            break
    assert checked == 4


# -------------------------------------------- formule d'addition complète
def test_addition_is_complete(torsion_points):
    """Aucune paire de points (neutre, torsion, ordre mixte...) ne provoque de
    division par zéro. Cela vient du fait que d n'est pas un carré (voir test_security_field)."""
    order8 = next(t for t in torsion_points if order_of(t) == 8)
    pts = list(torsion_points) + [B, point_scalar_mult(5, B), point_add(B, order8)]
    for p in pts:
        for q in pts:
            assert is_on_curve(point_add(p, q))      # ne lève jamais ZeroDivisionError


def test_doubling_special_cases():
    order4, order2 = (SQRT_M1, 0), (0, P - 1)
    assert point_add(order4, order4) == order2
    assert point_add(order2, order2) == NEUTRE
    assert point_add(NEUTRE, NEUTRE) == NEUTRE


# ------------------------------------------------- multiplication scalaire
def test_scalar_mult_algebra():
    a, b = random.randrange(1, L), random.randrange(1, L)
    aB, bB = point_scalar_mult(a, B), point_scalar_mult(b, B)
    assert point_scalar_mult(a + b, B) == point_add(aB, bB)
    assert point_scalar_mult(a * b, B) == point_scalar_mult(a, bB)     # scalaire de ~506 bits


def test_scalar_mult_reduces_modulo_L_on_prime_subgroup():
    k = random.randrange(L)
    assert point_scalar_mult(k + L, B) == point_scalar_mult(k, B)
    assert point_scalar_mult(2 ** 256 + k, B) == point_scalar_mult((2 ** 256 + k) % L, B)
    assert point_scalar_mult(L - 1, B) == point_negate(B)
    assert point_scalar_mult(L + 1, B) == B


def test_scalar_mult_on_torsion_is_periodic_mod_8(torsion_points):
    for t in torsion_points:
        for k in range(17):
            assert point_scalar_mult(k, t) == point_scalar_mult(k % 8, t)


def test_scalar_mult_edge_scalars(torsion_points):
    for t in torsion_points + [B]:
        assert point_scalar_mult(0, t) == NEUTRE
        assert point_scalar_mult(1, t) == t
    for k in (0, 1, 2, 7, L, 2 ** 255):
        assert point_scalar_mult(k, NEUTRE) == NEUTRE
    acc = B
    for _ in range(200):
        acc = point_add(acc, acc)
    assert point_scalar_mult(2 ** 200, B) == acc


# --------------------------------------------- limite connue (à documenter)
def _count_additions(k):
    with patch.object(cp, "point_add", wraps=cp.point_add) as spy:
        cp.point_scalar_mult(k, B)
    return spy.call_count


def test_KNOWN_LIMITATION_not_constant_time():
    """DOCUMENTE une faiblesse : le nombre d'opérations dépend des bits du scalaire.

    Pour k de n bits et de poids de Hamming h, double-and-add fait n doublements
    + h additions. Deux scalaires de même longueur mais de poids différents
    coûtent donc un nombre d'opérations différent : c'est ce qu'exploite une
    attaque par mesure du temps sur la clé privée `a` lors d'une SIGNATURE.
    Ce test est déterministe (pas de mesure de temps, donc pas de test instable).

    Il PASSE aujourd'hui. Le jour où tu passes à une échelle de Montgomery à
    temps constant, il échouera : remplace alors son assertion finale par `==`.
    """
    few = 1 << 200              # 201 bits, un seul bit à 1
    many = (1 << 201) - 1       # 201 bits, tous à 1
    n_few, n_many = _count_additions(few), _count_additions(many)
    assert n_few == 201 + 1
    assert n_many == 201 + 201
    assert n_few != n_many
