from ed25519.parameters import *
from ed25519.curvePoint_operation import (is_on_curve,point_add,point_scalar_mult, point_mul_cofactor,is_small_order,is_in_prime_subgroup,point_negate,point_sub, is_neutral)

#test is_on_curve
#en gros elle accpet les valeur de Fp qui sont entre 0 et P-1 et qui satisfont l'equation de la courbe ed25519 et qui sont des entiers et qui sont des tuples de deux elements (x,y) sinon elle retourne False xdoit etre inferieur a P et superieur ou egal a 0 et y doit etre inferieur a P et superieur ou egal a 0 et x et y doivent etre des entiers et le point doit etre un tuple de deux elements sinon elle retourne False 

def test_is_on_curve():
    #point valides 
    assert is_on_curve(POINT_BASE) == True
    assert is_on_curve(NEUTRE) == True

    #cordonner de Fp qui ne sont pas sur la courbe
    assert is_on_curve((P, 1)) == False
    assert is_on_curve((-1, 1)) == False

    #cordonner de Fp qui ne sont pas des entiers
    assert is_on_curve((1.5, 2)) == False
    assert is_on_curve((1, "2")) == False

    #cordonner de Fp qui ne sont pas des tuples
    assert is_on_curve([1, 2]) == False
    assert is_on_curve(1) == False
    assert is_on_curve(None) == False
    
    #point qui ne sont pas sur la courbe
    assert is_on_curve((0, 0)) == False
    assert is_on_curve((1, 0)) == False

    

test_is_on_curve()

#test point_add
def test_point_add():
    P1 = POINT_BASE
    P2 = point_scalar_mult(2, POINT_BASE)

    #point valides
    assert point_add(P1,NEUTRE) == P1
    assert point_add(NEUTRE,P1) == P1

    #addition avec le point oppose
    assert point_add(P1, point_negate(P1)) == NEUTRE

    #commutativite
    assert point_add(P1, P2) == point_add(P2, P1)

    #associativite
    P3 = point_scalar_mult(3, POINT_BASE)
    assert point_add(P1, point_add(P2, P3)) == point_add(point_add(P1, P2), P3)

    #verfier que le resultat est sur la courbe
    result = point_add(P1, P2)
    assert is_on_curve(result) == True
    
    #donnes invalides
    try:
        point_add(P1, (P, 1))
    except ValueError as e:
        assert str(e) == "Les deux points doivent appartenir a la courbe ed25519."
    else:
        assert False, "Une exception ValueError aurait dû être levée."

test_point_add()

def test_point_scalar_mult():
    P1 = POINT_BASE
    #test multiplication par 0
    assert point_scalar_mult(0, P1) == NEUTRE

    #test multiplication par 1
    assert point_scalar_mult(1, P1) == P1

    #test multiplication par 2
    assert point_scalar_mult(2, P1) == point_add(P1, P1)

    #test multiplication par L
    assert point_scalar_mult(L, P1) == NEUTRE

    #test multiplication par un nombre negatif
    try:
        point_scalar_mult(-1, P1)
    except ValueError as e:
        assert str(e) == "k doit être positif ou nul."
    else:
        assert False, "Une exception ValueError aurait dû être levée."

    #test scalaire non entier
    for k in [1.5, "2", None]:
        try:
            point_scalar_mult(k, P1)
        except TypeError as e:
            assert str(e) == "k doit être un entier."
        else:
            assert False, "Une exception TypeError aurait dû être levée."

    #POint non sur la courbe
    try:
        point_scalar_mult(1, (P, 1))
    except ValueError as e:
        assert str(e) == "Le point doit appartenir à la courbe Ed25519."
    else:
        assert False, "Une exception ValueError aurait dû être levée."

    #verifier que le resultat est sur la courbe
    result = point_scalar_mult(5, P1)
    assert is_on_curve(result) == True

test_point_scalar_mult()

def test_point_mul_cofactor():
    P1 = POINT_BASE
    #test multiplication par LE POINT NEUTRE
    assert point_mul_cofactor(NEUTRE) == NEUTRE

    #MUltiplication par le point de base
    result = point_mul_cofactor(P1)
    assert is_on_curve(result) == True

    #verifier que le resultat est sur la courbe
    assert result == point_scalar_mult(COFACTEUR, P1)

    #POint non sur la courbe
    try:
        point_mul_cofactor((P, 1))
    except ValueError as e:
        assert str(e) == "Le point doit appartenir a la courbe ed25519."
    else:
        assert False, "Une exception ValueError aurait dû être levée."
    
test_point_mul_cofactor()

def test_is_small_order():
    P1 = POINT_BASE
    #test point de petit ordre
    assert is_small_order(NEUTRE) == True

    #test point de grand ordre
    assert is_small_order(P1) == False

    #POint non sur la courbe
    try:
        is_small_order((P, 1))
    except ValueError as e:
        assert str(e) == "Le point doit appartenir a la courbe ed25519."
    else:
        assert False, "Une exception ValueError aurait dû être levée."

test_is_small_order()

def test_is_in_prime_subgroup():
    P1 = POINT_BASE
    #test point de petit ordre
    assert is_in_prime_subgroup(NEUTRE) == True

    #test point de grand ordre
    assert is_in_prime_subgroup(P1) == True

    #POint non sur la courbe
    try:
        is_in_prime_subgroup((P, 1))
    except ValueError as e:
        assert str(e) == "Le point doit appartenir a la courbe ed25519."
    else:
        assert False, "Une exception ValueError aurait dû être levée."

    P_test =(0,P-1)
    assert is_on_curve(P_test) == True
    assert is_in_prime_subgroup(P_test) == False


test_is_in_prime_subgroup()

def test_point_negate():
    P1 = POINT_BASE
    #test point de petit ordre
    assert point_negate(NEUTRE) == NEUTRE

    #test point de grand ordre
    result = point_negate(P1)
    assert is_on_curve(result) == True
    
    # test -(-P1) = P1
    assert point_negate(result) == P1

    #verifier que le resultat est sur la courbe
    assert point_add(P1, result) == NEUTRE

    #POint non sur la courbe
    try:
        point_negate((P, 1))
    except ValueError as e:
        assert str(e) == "Le point doit appartenir a la courbe ed25519."
    else:
        assert False, "Une exception ValueError aurait dû être levée."

test_point_negate()

def test_point_sub():
    P1 = POINT_BASE
    P2 = point_scalar_mult(2, POINT_BASE)
    
    #test soustraction 
    assert point_sub(P1, NEUTRE) == P1
    assert point_sub(NEUTRE, P1) == point_negate(P1)
    assert point_sub(P1, P1) == NEUTRE

    #2*P1 - P1 = P1
    assert point_sub(P2, P1) == P1

    #invalid points
    try:
        point_sub(P1, (P, 1))
    except ValueError as e:
        assert str(e) == "Les deux points doivent appartenir a la courbe ed25519."
    else:
        assert False, "Une exception ValueError aurait dû être levée."

    try:
        point_sub((P, 1), P1)
    except ValueError as e:
        assert str(e) == "Les deux points doivent appartenir a la courbe ed25519."
    else:
        assert False, "Une exception ValueError aurait dû être levée."
    
    #verfier que le resultat est sur la courbe
    result = point_sub(P2, P1)
    assert is_on_curve(result) == True

test_point_sub()

def test_is_neutral():
    assert is_neutral(NEUTRE) == True
    assert is_neutral(POINT_BASE) == False

    P2 = point_scalar_mult(2, POINT_BASE)
    assert is_neutral(P2) == False

    try:
        is_neutral((P, 1))
    except ValueError as e:
        assert str(e) == "Le point doit appartenir a la courbe ed25519."
    else:
        assert False, "Une exception ValueError aurait dû être levée."

    assert is_neutral(point_add(POINT_BASE, point_negate(POINT_BASE))) == True

test_is_neutral()