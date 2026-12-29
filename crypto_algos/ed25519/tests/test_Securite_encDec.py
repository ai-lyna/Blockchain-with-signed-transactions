"""Tests de sécurité de encoding_decoding.py
"""
import os
import random

import pytest

from ed25519.parameters import P, L, POINT_BASE, NEUTRE
from ed25519.encoding_decoding import encode_point, decode_point, recover_x
from ed25519.curvePoint_operation import (
    is_on_curve, point_add, point_negate, point_scalar_mult, is_small_order,
)

MASK_255 = (1 << 255) - 1
SIGN_BIT = 1 << 255


def to_bytes(n):
    return n.to_bytes(32, "little")


INVALID_POINTS = [
    (P, 1), (1, P), (-1, 1), (1, -1),        # hors de [0, P)
    (1, 1), (0, 0), (2, 2),                  # dans Fp mais pas sur la courbe
    (1.5, 2), (0, "1"), (None, None),        # mauvais types de coordonnées
    (False, True),                           # bool != int (même si False == 0)
    (0,), (0, 1, 2), [0, 1],                 # mauvaise forme
    "invalid", 123, None, b"\x01" * 32,
]


# ---------------------------------------------------------------- encode_point
@pytest.mark.parametrize("bad", INVALID_POINTS, ids=lambda p: repr(p)[:25])
def test_encode_rejects_invalid_points(bad):
    # Selon ton implémentation c'est ValueError (code montré) ou TypeError.
    with pytest.raises((ValueError, TypeError)):
        encode_point(bad)


def test_encode_rejects_non_reduced_coordinates():
    # (x + P, y) représente le même point mathématique mais ne doit PAS être accepté :
    # sinon on aurait plusieurs représentations d'un même point.
    x, y = POINT_BASE
    for bad in [(x + P, y), (x, y + P), (x - P, y), (x, y - P)]:
        with pytest.raises((ValueError, TypeError)):
            encode_point(bad)


def test_encoding_is_canonical_and_injective():
    seen = set()
    pt = NEUTRE
    for _ in range(25):
        enc = encode_point(pt)
        assert len(enc) == 32 and enc not in seen      # 2 points différents -> 2 encodages
        seen.add(enc)
        y = int.from_bytes(enc, "little") & MASK_255
        assert y < P                                   # y toujours réduit
        pt = point_add(pt, POINT_BASE)


def test_negation_flips_only_the_sign_bit():
    # -(x, y) = (-x, y) : seule la parité de x change, donc seul le bit 255 change.
    for k in (1, 2, 3, 12345):
        p = point_scalar_mult(k, POINT_BASE)
        e1 = int.from_bytes(encode_point(p), "little")
        e2 = int.from_bytes(encode_point(point_negate(p)), "little")
        assert e1 ^ e2 == SIGN_BIT


# ---------------------------------------------------------------- aller-retour
@pytest.fixture
def torsion_points():
    found = set()

    y = 0
    while len(found) < 8 and y < 2000:
        encoded = y.to_bytes(32, "little")
        point = decode_point(encoded)

        if point is not None:
            torsion_point = point_scalar_mult(L, point)
            found.add(torsion_point)

        y += 1

    assert len(found) == 8
    return list(found)
def test_roundtrip_torsion_points(torsion_points):
    # decode ne rejette PAS les points de petit ordre : c'est le rôle de verify.
    for t in torsion_points:
        decoded = decode_point(encode_point(t))
        assert decoded == t
        assert is_small_order(decoded)


def test_roundtrip_random_points_and_negatives():
    for _ in range(6):
        p = point_scalar_mult(random.randrange(1, L), POINT_BASE)
        for q in (p, point_negate(p)):
            assert decode_point(encode_point(q)) == q


# ---------------------------------------------------------------- decode_point
@pytest.mark.parametrize("bad", ["a" * 32, None, 123, [0] * 32, 3.5])
def test_decode_rejects_wrong_types(bad):
    # Une chaîne str de 32 caractères a la bonne longueur mais n'est pas des octets.
    with pytest.raises(TypeError):
        decode_point(bad)


@pytest.mark.parametrize("n", [0, 1, 31, 33, 64])
def test_decode_rejects_wrong_lengths(n):
    with pytest.raises(ValueError):
        decode_point(b"\x00" * n)


def test_decode_rejects_non_canonical_y():
    # y doit être dans [0, P). Les valeurs y = P + k (k = 0..18) tiennent encore
    # sur 255 bits : ce sont des "doubles" de y = k. Elles doivent être refusées,
    # même quand y = k serait un y valide (k = 1 : le neutre).
    for k in range(19):
        assert decode_point(to_bytes(P + k)) is None
        assert decode_point(to_bytes((P + k) | SIGN_BIT)) is None
    assert decode_point(b"\xff" * 32) is None


def test_decode_rejects_negative_zero():
    # x = 0 n'a pas de "signe" : l'encodage avec bit de signe 1 est invalide.
    # Cas y = 1 (neutre) et y = P-1 (point d'ordre 2).
    for y in (1, P - 1):
        assert decode_point(to_bytes(y | SIGN_BIT)) is None
        assert decode_point(to_bytes(y)) == (0, y)


def test_decode_rejects_y_without_square_root():
    # environ un y sur deux n'a pas de x : on en trouve vite un (boucle bornée)
    y = next((y for y in range(2, 200) if recover_x(y, 0) is None), None)
    assert y is not None
    assert decode_point(to_bytes(y)) is None
    assert decode_point(to_bytes(y | SIGN_BIT)) is None


def test_decode_accepts_bytearray():
    enc = encode_point(POINT_BASE)
    assert decode_point(bytearray(enc)) == POINT_BASE


def test_decode_random_bytes_is_strict():
    """Propriété clé : si un décodage réussit, le point est valide ET ré-encoder
    redonne EXACTEMENT les octets d'entrée. Donc aucune entrée non canonique
    n'est acceptée."""
    ok = ko = 0
    for _ in range(400):
        data = os.urandom(32)
        pt = decode_point(data)
        if pt is None:
            ko += 1
            continue
        ok += 1
        assert is_on_curve(pt)
        assert encode_point(pt) == data
    assert ok > 0 and ko > 0      # environ la moitié des y ont un x


def test_decode_never_crashes_on_structured_inputs():
    patterns = [to_bytes(1 << i) for i in range(256)]       # un seul bit à 1
    patterns += [to_bytes(MASK_255 - (1 << i)) for i in range(0, 255, 8)]
    patterns += [b"\x00" * 32, b"\xff" * 32, b"\x80" + b"\x00" * 31, b"\x00" * 31 + b"\x80"]
    for data in patterns:
        pt = decode_point(data)                    # ne doit jamais lever
        if pt is not None:
            assert is_on_curve(pt)
            assert encode_point(pt) == data


def test_y_zero_gives_two_opposite_points_of_order_4():
    p0 = decode_point(bytes(32))                   # y = 0, signe 0
    p1 = decode_point(bytes(31) + b"\x80")         # y = 0, signe 1
    assert p0 is not None and p1 is not None and p0 != p1
    assert p0[1] == 0 and p1[1] == 0
    assert point_add(p0, p1) == NEUTRE             # (x,0) + (-x,0) = neutre
    for q in (p0, p1):
        assert is_small_order(q)
        assert point_add(q, q) == (0, P - 1)       # 2*(ordre 4) = ordre 2


# ------------------------------------------------------------------ recover_x
def test_recover_x_is_consistent():
    rng = random.Random(7)
    for _ in range(200):
        y, bit = rng.randrange(P), rng.randrange(2)
        x = recover_x(y, bit)
        if x is not None:
            assert 0 <= x < P
            assert x % 2 == bit                    # bonne parité
            assert is_on_curve((x, y))


def test_recover_x_rejects_bool_and_out_of_range():
    assert recover_x(True, 0) is None
    assert recover_x(5, False) is None
    assert recover_x(5, 2) is None
    assert recover_x(-1, 0) is None
    assert recover_x(P, 0) is None