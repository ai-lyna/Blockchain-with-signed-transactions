from .parameters import P , D , NEUTRE , COFACTEUR , L

from .field_arithmetic import (
    field_inv_euclid,
    field_neg,
    is_integer,
    field_add,
    field_sub,
    field_mul, 
)

'''VERIFICATION DE L'APPARTENANCE D'UN POINT A LA COURBE ED25519'''
#la formule est : y² - x² = 1 + d*x²*y² mod p

def is_on_curve(point):  

    if not isinstance(point, tuple) or len(point) != 2:
        return False

    x, y = point
    
    if not is_integer(x) or not is_integer(y):
        return False

    # Verifier que les coordonnees sont dans Fp
    if not (0 <= x < P and 0 <= y < P):
        return False

    # Calculer x² et y² modulo p 
    x2 = field_mul(x, x)
    y2 = field_mul(y, y)

    # Calculer y² - x²
    membre_gauche = field_sub(y2, x2)

    # Calculer 1 + d*x²*y²
    membre_droit = field_add(1, field_mul(D, field_mul(x2, y2)))

    # Comparer les deux membres
    return membre_gauche == membre_droit



'''ADDITION DE POINTS SUR LA COURBE ED25519'''

def point_add(Point1, Point2):

    if not is_on_curve(Point1) or not is_on_curve(Point2):
        raise ValueError("Les deux points doivent appartenir a la courbe ed25519.")

    x1, y1 = Point1
    x2, y2 = Point2

    # Calcul des numerateurs  
    Nx = field_add(field_mul(x1, y2), field_mul(y1, x2))
    Ny = field_add(field_mul(y1, y2), field_mul(x1, x2))

    # Calcul d*x1*x2*y1*y2
    T = field_mul(D, field_mul(x1, field_mul(x2, field_mul(y1, y2))))

    # Calcul des denominateurs
    Dx = field_add(1, T)      
    Dy = field_sub(1, T)

    # Calcul des inverses modulaires
    Dx_inv = field_inv_euclid(Dx)
    Dy_inv = field_inv_euclid(Dy)

    # Calcul des coordonnees du point resultat
    x3 = field_mul(Nx, Dx_inv)
    y3 = field_mul(Ny, Dy_inv)

    return (x3, y3)



'''MULTIPLICATION SCALAIRE D'UN POINT AVEC L'ALGORITHME DOUBLE-AND-ADD'''

def point_scalar_mult(k, point):

    if not is_integer(k):
        raise TypeError("k doit être un entier.")

    if k < 0:
        raise ValueError("k doit être positif ou nul.")

    if not is_on_curve(point):
        raise ValueError("Le point doit appartenir à la courbe Ed25519.")

    # Initialisation 
    resultat = NEUTRE
    courant = point

    # Realiser le Double-and-Add
    while k > 0:

        # Si le bit de droite vaut 1    
        if k % 2 == 1:
            resultat = point_add(resultat, courant)

        # Doubler le point courant
        courant = point_add(courant, courant)

        # Passer au bit suivant
        k = k // 2

    return resultat

''' VERIFIER L'ORDRE D'UN POINT ET L'APPARTENANCE AU SOUS-GROUPE D'ORDRE PREMIER'''

def point_mul_cofactor(point):
    if not is_on_curve(point):
        raise ValueError("Le point doit appartenir a la courbe ed25519.")
    return point_scalar_mult(COFACTEUR, point)  

def is_small_order(point):
     if not is_on_curve(point):
                      raise ValueError("Le point doit appartenir a la courbe ed25519.")
     return point_mul_cofactor(point) == NEUTRE


def is_in_prime_subgroup(point):
    if not is_on_curve(point):
        raise ValueError("Le point doit appartenir a la courbe ed25519.")
    return point_scalar_mult(L, point) == NEUTRE       
    
    
    
'''D'AUTRE OPERATIONS SUR LES POINTS , ON VAS PAS LES UTILISER DANS LE CADRE DE NOTRE PROJET
    MAIS ON LES A RAJOUTER POUR AVOIR UNE IMPLEMENTATION COMPLETE DES OPERATIONS SUR LA COURBE ED25519'''  


#  -(x, y) = (-x, y)  
def point_negate(Point):

    if not is_on_curve(Point):
        raise ValueError("Le point doit appartenir a la courbe ed25519.")
    x, y = Point
    
    return (field_neg(x), y)  

    
def point_sub(Point1, Point2):
  
    if not is_on_curve(Point1) or not is_on_curve(Point2):
        raise ValueError("Les deux points doivent appartenir a la courbe ed25519.")
      
    return point_add(Point1, point_negate(Point2))  


def is_neutral(point):
  
    if not is_on_curve(point):
        raise ValueError("Le point doit appartenir a la courbe ed25519.")
      
    return point == NEUTRE
