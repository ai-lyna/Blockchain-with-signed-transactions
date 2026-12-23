import random

import pytest

from ed25519.parameters import P, L, D, SQRT_M1
from ed25519.field_arithmetic import (
    is_integer, is_field_element, is_scalar,
    field_add, field_sub, field_mul, field_neg, field_inv_euclid, field_pow,
    field_div, field_sqrt,
    scalar_reduce, scalar_add, scalar_sub, scalar_neg, scalar_mul, scalar_Pow,
    scalar_inv_euclid, scalar_div,
)

NAME = lambda v: getattr(v, "__name__", None)   # None => id par défaut de pytest

# Valeurs aux frontières : 0, 1, P-1, P, P+1, multiples, négatifs, très grands entiers
EDGE = [0, 1, 2, P - 1, P, P + 1, 2 * P, -1, -P, -P - 1,
        2 ** 255, 2 ** 256 - 1, 2 ** 600, L - 1, L, L + 1]

BAD_TYPES = [True, False, 1.0, 2.5, float("nan"), "5", b"5", None, [1], (1,), {1}, 1 + 2j, object()]

UNARY = [field_neg, field_inv_euclid, field_sqrt, scalar_reduce, scalar_neg, scalar_inv_euclid]
BINARY = [field_add, field_sub, field_mul, field_pow, field_div,scalar_add, scalar_sub, scalar_mul, scalar_Pow, scalar_div]

BINARY_REF = {
    field_add: (lambda a, b: a + b, P), field_sub: (lambda a, b: a - b, P),
    field_mul: (lambda a, b: a * b, P),
    scalar_add: (lambda a, b: a + b, L), scalar_sub: (lambda a, b: a - b, L),
    scalar_mul: (lambda a, b: a * b, L),
}


def miller_rabin(n, bases=(2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53)):
    if n < 2:
        return False
    for p in bases:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


# ------------------------------------------------------------ types incorrects
@pytest.mark.parametrize("fn", UNARY, ids=NAME)
def test_unary_functions_reject_bad_types(fn):
    for bad in BAD_TYPES:
        with pytest.raises(TypeError):
            fn(bad)


@pytest.mark.parametrize("fn", BINARY, ids=NAME)
def test_binary_functions_reject_bad_types_in_each_position(fn):
    for bad in BAD_TYPES:
        for pos in (0, 1):
            args = [3, 3]
            args[pos] = bad
            with pytest.raises(TypeError):
                fn(*args)


def test_predicates_reject_bool_and_floats():
    # bool est une sous-classe de int en Python : True + 1 == 2, piège classique.
    for f in (is_integer, is_field_element, is_scalar):
        assert f(True) is False and f(False) is False
        assert f(1.0) is False and f("1") is False and f(None) is False
    assert is_integer(2 ** 1000) and is_integer(-5)
    assert is_field_element(0) and is_field_element(P - 1)
    assert not is_field_element(P) and not is_field_element(-1)
    assert is_scalar(0) and is_scalar(L - 1)
    assert not is_scalar(L) and not is_scalar(-1)


# --------------------------------------------------- valeurs limites : résultats
@pytest.mark.parametrize("fn", list(BINARY_REF), ids=NAME)
def test_binary_ops_edge_values_are_correct_and_reduced(fn):
    op, m = BINARY_REF[fn]
    for a in EDGE:
        for b in EDGE:
            r = fn(a, b)
            assert type(r) is int
            assert 0 <= r < m
            assert r == op(a, b) % m


@pytest.mark.parametrize("fn, m", [(field_neg, P), (scalar_neg, L), (scalar_reduce, L)],
                         ids=["field_neg", "scalar_neg", "scalar_reduce"])
def test_unary_ops_edge_values_are_reduced(fn, m):
    for a in EDGE:
        r = fn(a)
        assert type(r) is int and 0 <= r < m
    assert fn(0) == 0 or fn is scalar_reduce
    for a in EDGE:
        if fn is not scalar_reduce:
            assert (a + fn(a)) % m == 0


@pytest.mark.parametrize("fn, m", [(field_pow, P), (scalar_Pow, L)], ids=NAME)
def test_pow_edge_values(fn, m):
    for a in EDGE:
        for e in (0, 1, 2, 3, m - 2, m - 1, m, 2 ** 300):
            assert fn(a, e) == pow(a, e, m)
    assert fn(0, 0) == 1                       # convention de Python : 0^0 = 1
    for e in (-1, -m, -(2 ** 300)):
        with pytest.raises(ValueError):
            fn(2, e)


def test_fermat_little_theorem():
    rng = random.Random(3)
    for _ in range(50):
        a = rng.randrange(1, P)
        assert field_pow(a, P - 1) == 1
        assert field_pow(a, P) == a


def test_huge_integers_do_not_overflow():
    assert field_mul(2 ** 1000, 2 ** 1000) == pow(2, 2000, P)
    assert field_add(2 ** 1000, -(2 ** 1000)) == 0
    a = 2 ** 600 + 1
    assert field_mul(a, field_inv_euclid(a)) == 1


# ----------------------------------------------------------------- inverses
@pytest.mark.parametrize("inv, m", [(field_inv_euclid, P), (scalar_inv_euclid, L)], ids=NAME)
def test_inverse_edge_cases(inv, m):
    for z in (0, m, 2 * m, -m, 10 * m):        # tous congrus à 0 : aucun inverse
        with pytest.raises(ZeroDivisionError):
            inv(z)
    for a in (1, 2, m - 1, m - 2, m + 1, -1, 2 ** 254, 2 ** 300 + 7):
        r = inv(a)
        assert type(r) is int and 0 <= r < m
        assert a * r % m == 1
        assert r == pow(a, -1, m)               # comparaison avec l'inverse de Python


@pytest.mark.parametrize("inv, m", [(field_inv_euclid, P), (scalar_inv_euclid, L)], ids=NAME)
def test_inverse_random_matches_fermat_and_is_involution(inv, m):
    rng = random.Random(5)
    for _ in range(200):
        a = rng.randrange(1, m)
        r = inv(a)
        assert r == pow(a, m - 2, m)            # a^(m-2) = a^-1 car m est premier
        assert inv(r) == a                      # (a^-1)^-1 = a


def test_division_edge_cases():
    rng = random.Random(9)
    for _ in range(100):
        a, b = rng.randrange(P), rng.randrange(1, P)
        assert field_mul(field_div(a, b), b) == a
    for b in (0, P, -P, 3 * P):
        with pytest.raises(ZeroDivisionError):
            field_div(5, b)
    for b in (0, L, -L):
        with pytest.raises(ZeroDivisionError):
            scalar_div(5, b)


# --------------------------------------------------------------- racine carrée
def test_sqrt_edge_values():
    assert field_sqrt(0) == 0 and field_sqrt(P) == 0
    for a in (1, 4, 9, P - 1, P + 4, -1, 2 * P + 9):
        r = field_sqrt(a)
        assert r * r % P == a % P


def test_sqrt_agrees_with_euler_criterion_and_covers_both_branches():
    """a est un carré <=> a^((P-1)/2) = 1 (critère d'Euler).
    field_sqrt a 2 chemins : x = a^((P+3)/8) convient directement, ou bien il
    faut multiplier par sqrt(-1). On vérifie qu'on teste bien les deux."""
    rng = random.Random(11)
    direct = corrected = 0
    for _ in range(200):
        a = rng.randrange(1, P)
        if pow(a, (P - 1) // 2, P) == 1:
            x = pow(a, (P + 3) // 8, P)
            if x * x % P == a:
                direct += 1
            else:
                corrected += 1
            r = field_sqrt(a)
            assert r * r % P == a
        else:
            with pytest.raises(ValueError):
                field_sqrt(a)                    # jamais de fausse racine
    assert direct > 0 and corrected > 0


# ------------------------------------------------------ paramètres de la courbe
def test_moduli_and_curve_constants_are_sound():
    assert miller_rabin(P) and miller_rabin(L)   # les inverses (Fermat/Euclide) supposent P et L premiers
    assert P % 8 == 5                            # condition pour la formule de racine carrée de field_sqrt
    assert SQRT_M1 * SQRT_M1 % P == P - 1
    assert (121666 * D + 121665) % P == 0        # d = -121665/121666
    # d n'est PAS un carré : c'est ce qui rend la formule d'addition complète
    # (le dénominateur 1 ± d·x1·x2·y1·y2 ne s'annule jamais).
    assert pow(D, (P - 1) // 2, P) == P - 1
    with pytest.raises(ValueError):
        field_sqrt(D)
