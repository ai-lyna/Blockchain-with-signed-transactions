# secp256k1.py
# Courbe elliptique secp256k1 : y^2 = x^3 + 7 sur le corps fini F_p.
# Un point est un couple (x, y). Le point à l'infini est représenté par None.

from modulaire import inverse_modulaire

# ----- Paramètres de la courbe -----
p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F  # module du corps
a = 0                                                                  # coefficient a
b = 7                                                                  # coefficient b
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # ordre du point de base
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (Gx, Gy)                                                           # point de base


def est_sur_courbe(point):
    """Vérifie qu'un point satisfait l'équation y^2 = x^3 + 7 (mod p)."""
    if point is None:  # le point à l'infini appartient toujours à la courbe
        return True
    x, y = point
    return (y * y - (x * x * x + a * x + b)) % p == 0


def addition_points(P1, P2):
    """Addition de deux points de la courbe (loi de groupe)."""
    # Cas où l'un des points est le point à l'infini (élément neutre)
    if P1 is None:
        return P2
    if P2 is None:
        return P1

    x1, y1 = P1
    x2, y2 = P2

    # Cas où P2 = -P1 : la somme est le point à l'infini
    if x1 == x2 and (y1 + y2) % p == 0:
        return None

    # Calcul de la pente de la droite (lambda)
    if P1 == P2:
        # Doublement : pente de la tangente
        pente = (3 * x1 * x1 + a) * inverse_modulaire(2 * y1, p) % p
    else:
        # Addition de deux points distincts : pente de la sécante
        pente = (y2 - y1) * inverse_modulaire(x2 - x1, p) % p

    # Coordonnées du point résultat
    x3 = (pente * pente - x1 - x2) % p
    y3 = (pente * (x1 - x3) - y1) % p
    return (x3, y3)


def multiplication_scalaire(k, point):
    """Calcule k * point par la méthode double-and-add."""
    resultat = None      # on part du point à l'infini
    ajout = point        # puissances de 2 du point : P, 2P, 4P, ...

    while k > 0:
        if k & 1:                                      # si le bit courant de k vaut 1
            resultat = addition_points(resultat, ajout)
        ajout = addition_points(ajout, ajout)          # doublement
        k >>= 1                                        # passage au bit suivant

    return resultat