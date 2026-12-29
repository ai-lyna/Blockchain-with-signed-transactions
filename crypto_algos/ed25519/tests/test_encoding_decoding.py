from ed25519.parameters import POINT_BASE, NEUTRE, P ,D
from ed25519.encoding_decoding import encode_point, decode_point,recover_x,recover_point
from ed25519.field_arithmetic import field_mul,field_sub, field_add, field_inv_euclid
from ed25519.curvePoint_operation import is_on_curve
import pytest

def test_encode_point():
    encoded = encode_point(POINT_BASE)
    encoded_neutral = encode_point(NEUTRE)
    #test that the encoded point is a bytes object of length 32
    assert isinstance(encoded, bytes)
    assert len(encoded) == 32
    #test that the encoded neutral point is a bytes object of length 32
    assert isinstance(encoded_neutral, bytes)
    assert len(encoded_neutral) == 32

    #test invalid input types for encode_point
    try:
        encode_point("invalid")
    except TypeError:
        pass
    else:
        assert False, "Expected TypeError for invalid input type"
    #test invalid input types for encode_point
    try:
        encode_point(123)
    except TypeError:
        pass
    else:
        assert False, "Expected TypeError for invalid input type"
    #test invalid input values for encode_point
    try:
        encode_point((P, 0))
    except ValueError:
        pass
    else:
        assert False, "Expected ValueError for invalid input value"



def test_decode_point():
    encoded = encode_point(POINT_BASE)
    encoded_neutral = encode_point(NEUTRE)

    #test that the decoded point is equal to the original point
    assert decode_point(encoded) == POINT_BASE
    assert decode_point(encoded_neutral) == NEUTRE

    # Test longueur incorrecte
    with pytest.raises(ValueError):
        decode_point(b'\x00' * 31)

    with pytest.raises(ValueError):
        decode_point(b'\x00' * 33)

    #type incorrecte
    try:
        decode_point("invalid")
    except TypeError:
        pass
    else:
        assert False, "Expected TypeError for invalid input type"

    #test valeur incorrecte
    invalid_encoded = P.to_bytes(32, byteorder="little")
    assert decode_point(invalid_encoded) is None


def test_recover_x():
    x,y = POINT_BASE
    x_bit = x % 2

    recovered_x = recover_x(y, x_bit)
    #test that the recovered x is equal to the original x
    assert recovered_x == x
    #test racine possedee la bonne parite
    x_recovered = recover_x(y,x_bit)
    assert x_recovered % 2 == x_bit
    #test cas particulier x = 0
    recovered_x_zero = recover_x(1, 0)
    assert recovered_x_zero == 0
    assert recover_x(1, 1) is None
    #coordonnees y invalides
    for i in [-1,P ,1.5,"2",None]:
        assert recover_x(i, 0) is None
        assert recover_x(i, 1) is None
    #verfication de la parite incorrecte
    for i in [-1,P ,1.5,"0",None]:
        assert recover_x(1, i) is None

    #test racine recuperee correspon bien a x^2
    x_recovered = recover_x(y, x_bit)
    x2 = field_mul(x_recovered, x_recovered)
    y2 = field_mul(y, y)
    expected_x2 = field_mul(field_sub(y2, 1),
        field_inv_euclid(field_add(1, field_mul(D, y2))))
    assert x2 == expected_x2


def test_recover_point():
    x,y = POINT_BASE
    x_bit = x % 2

    recovered_point = recover_point(y, x_bit)
    #test that the recovered point is equal to the original point
    assert recovered_point == POINT_BASE

    #test that the recovered point is on the curve
    assert is_on_curve(recovered_point)

    #test invalid y values
    for i in [-1,P ,1.5,"2",None]:
        assert recover_point(i, 0) is None
        assert recover_point(i, 1) is None

    #test invalid x_bit values
    for i in [-1,P ,1.5,"0",None]:
        assert recover_point(1, i) is None


def test_encode_decode_roundtrip():
    from ed25519.curvePoint_operation import point_scalar_mult

    points = [
        POINT_BASE,
        NEUTRE,
        point_scalar_mult(2, POINT_BASE),
        point_scalar_mult(3, POINT_BASE),
        point_scalar_mult(10, POINT_BASE)
    ]

    for point in points:
        encoded = encode_point(point)
        decoded = decode_point(encoded)

        assert decoded == point
