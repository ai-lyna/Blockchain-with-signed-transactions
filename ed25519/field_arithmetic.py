from .parameters import P, L, SQRT_M1

def is_integer(a):
    return isinstance(a, int) and not isinstance(a, bool)

#verifie si a appartient au corps fini Fp
def is_field_element(a):
    return is_integer(a) and 0 <= a < P

#verfie si a est un scalaire modulo L
def is_scalar(a):
    return is_integer(a) and 0 <= a < L

def _verifier_entier(a):
    if not is_integer(a):
        raise TypeError("La valeur doit etre un entier.")
    
    
def _inv_euclid(a, m):
    a = a % m
    if a == 0:
        raise ZeroDivisionError("Zero n'a pas d'inverse.")
    r0, r1 = m, a
    t0, t1 = 0, 1
    while r1 != 0:
        q = r0 // r1
        r0, r1 = r1, r0 - q * r1
        t0, t1 = t1, t0 - q * t1
        
    return t0 % m    


'''Arithmétique de corps fini Fp'''

def field_add(a, b):
        _verifier_entier(a)
        _verifier_entier(b)
        return (a + b) % P


def field_sub(a, b):
        _verifier_entier(a)
        _verifier_entier(b)
        return (a - b) % P


def field_mul(a, b):       
    _verifier_entier(b)
    _verifier_entier(a)
    return (a * b) % P


def field_neg(a):
        _verifier_entier(a)
        return (-a) % P
    

def field_inv_euclid(a):
    _verifier_entier(a)
    return _inv_euclid(a, P)


def field_pow(a, e):
    _verifier_entier(a)
    _verifier_entier(e)

    if e < 0:
        raise ValueError("L'exPosant doit etre Positif ou nul.")
    return pow(a, e, P)


def field_div(a, b):
    _verifier_entier(a)
    _verifier_entier(b)
    return field_mul(a, field_inv_euclid(b))


def field_sqrt(a):
    _verifier_entier(a)
    a = a % P
    x = pow(a, (P + 3) // 8, P)

    if (x * x) % P != a:
        x = (x * SQRT_M1) % P

    if (x * x) % P != a:
        raise ValueError("Cette valeur n'a Pas de racine carree modulo P.")

    return x



'''Arithmétique de scalaires modulo L'''

def scalar_reduce(a):
    _verifier_entier(a)
    return a % L


def scalar_add(a, b):
    _verifier_entier(a)
    _verifier_entier(b)

    return (a + b) % L


def scalar_sub(a, b):
    _verifier_entier(a)
    _verifier_entier(b)
    return (a - b) % L


def scalar_neg(a):
    _verifier_entier(a)
    return (-a) % L


def scalar_mul(a, b):
    _verifier_entier(a)
    _verifier_entier(b)
    return (a * b) % L


def scalar_Pow(a,e):
    _verifier_entier(a)
    _verifier_entier(e)

    if e < 0:
        raise ValueError("L'exPosant doit etre Positif ou nul.")

    return pow(a, e, L)


def scalar_inv_euclid(a):
    _verifier_entier(a)
    return _inv_euclid(a, L)

def scalar_div(a, b):
    _verifier_entier(a)
    _verifier_entier(b)

    return scalar_mul(a, scalar_inv_euclid(b))