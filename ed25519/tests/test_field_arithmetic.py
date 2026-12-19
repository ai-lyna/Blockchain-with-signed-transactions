import pytest

from ed25519.field_arithmetic import is_integer,is_field_element,is_scalar,field_add,field_sub,field_mul, field_neg,field_inv_euclid,field_pow,field_div,field_sqrt,scalar_reduce,scalar_add,scalar_sub,scalar_neg,scalar_mul,scalar_Pow,scalar_inv_euclid,scalar_div
from ed25519.parameters import P, L

def test_is_integer():
    assert is_integer(5) == True
    assert is_integer(-3) == True
    assert is_integer(0) == True
    assert is_integer(3.14) == False
    assert is_integer("string") == False
    assert is_integer([1, 2, 3]) == False

def test_is_field_element():
    assert is_field_element(5) == True
    assert is_field_element(-3) == False
    assert is_field_element(P - 1) == True
    assert is_field_element(P) == False
    assert is_field_element(3.14) == False
    assert is_field_element("string") == False
    assert is_field_element([1, 2, 3]) == False

def test_is_scalar():
    assert is_scalar(5) == True
    assert is_scalar(-3) == False
    assert is_scalar(L - 1) == True
    assert is_scalar(L) == False
    assert is_scalar(3.14) == False
    assert is_scalar("string") == False
    assert is_scalar([1, 2, 3]) == False
    assert is_scalar(0) == True

def test_field_add():
    assert field_add(5, 3) == 8
    assert field_add(P - 1, 1) == 0
    assert field_add(P - 2, 3) == 1

def test_field_sub():
    assert field_sub(5, 3) == 2
    assert field_sub(3, 5) == P - 2
    assert field_sub(P - 1, 1) == P - 2

def test_field_mul():
    assert field_mul(5, 3) == 15
    assert field_mul(P - 1, 2) == P - 2
    assert field_mul(P - 2, P - 3) == 6
def test_field_neg():
    assert field_neg(5) == P - 5
    assert field_neg(P - 1) == 1
    assert field_neg(0) == 0

def test_field_inv_euclid():
    assert field_inv_euclid(5) == pow(5, P - 2, P)
    assert field_inv_euclid(P - 1) == P - 1
    assert field_inv_euclid(1) == 1
    with pytest.raises(ZeroDivisionError):
        field_inv_euclid(0)
def test_field_pow():
    assert field_pow(2, 3) == 8
    assert field_pow(5, 0) == 1
    assert field_pow(0, 5) == 0
    assert field_pow(P + 1, 2) == 1

    with pytest.raises(ValueError):
        field_pow(2, -1)
def test_field_div():
    assert field_div(6, 2) == 3
    assert field_div(0, 5) == 0
    assert field_div(5, 1) == 5

    assert field_div(5, 2) * 2 % P == 5

    with pytest.raises(ZeroDivisionError):
        field_div(5, 0)

def test_field_sqrt():
    assert field_sqrt(0) == 0
    assert field_sqrt(1) in (1, P - 1)

    # 4 possède une racine carrée égale à 2 ou -2
    root = field_sqrt(4)
    assert root * root % P == 4

    # Vérification avec un carré construit
    a = 12345
    square = (a * a) % P
    root = field_sqrt(square)

    assert root * root % P == square


def test_field_sqrt_no_root():
    # 2 n'est pas un carré modulo P
    with pytest.raises(ValueError):
        field_sqrt(2)


def test_scalar_reduce():
    assert scalar_reduce(0) == 0
    assert scalar_reduce(L) == 0
    assert scalar_reduce(L + 5) == 5
    assert scalar_reduce(-1) == L - 1


def test_scalar_add():
    assert scalar_add(2, 3) == 5
    assert scalar_add(L - 1, 1) == 0
    assert scalar_add(L, 1) == 1


def test_scalar_sub():
    assert scalar_sub(5, 3) == 2
    assert scalar_sub(0, 1) == L - 1
    assert scalar_sub(L, 0) == 0


def test_scalar_neg():
    assert scalar_neg(5) == L - 5
    assert scalar_neg(0) == 0
    assert scalar_neg(L) == 0


def test_scalar_mul():
    assert scalar_mul(2, 3) == 6
    assert scalar_mul(L - 1, 2) == L - 2
    assert scalar_mul(0, 100) == 0


def test_scalar_pow():
    assert scalar_Pow(2, 3) == 8
    assert scalar_Pow(5, 0) == 1
    assert scalar_Pow(0, 5) == 0
    assert scalar_Pow(L + 1, 2) == 1

    with pytest.raises(ValueError):
        scalar_Pow(2, -1)


def test_scalar_inv_euclid():
    assert scalar_inv_euclid(1) == 1
    assert scalar_inv_euclid(2) * 2 % L == 1
    assert scalar_inv_euclid(L - 1) == L - 1

    with pytest.raises(ZeroDivisionError):
        scalar_inv_euclid(0)


def test_scalar_div():
    assert scalar_div(6, 2) == 3
    assert scalar_div(0, 5) == 0
    assert scalar_div(5, 1) == 5

    assert scalar_div(5, 2) * 2 % L == 5

    with pytest.raises(ZeroDivisionError):
        scalar_div(5, 0)


#  Verification des types incorrects
@pytest.mark.parametrize("function,args", [
    (field_add, ("5", 2)),
    (field_sub, (2.5, 1)),
    (field_mul, (True, 2)),
    (field_neg, ("5",)),
    (field_inv_euclid, (2.5,)),
    (field_pow, (2, "3")),
    (field_div, (5, None)),
    (field_sqrt, ("4",)),
    (scalar_reduce, ("5",)),
    (scalar_add, (2, True)),
    (scalar_sub, (2.5, 1)),
    (scalar_neg, ("5",)),
    (scalar_mul, (2, None)),
    (scalar_Pow, (2, "3")),
    (scalar_inv_euclid, (2.5,)),
    (scalar_div, (5, True)),
])
def test_invalid_types(function, args):
    with pytest.raises(TypeError):
        function(*args)