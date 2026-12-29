
from .curvePoint_operation import is_on_curve
from .parameters import P, D

from .field_arithmetic import (
    is_integer,
    field_add,
    field_sub,
    field_mul,
    field_inv_euclid,
    field_sqrt,
    field_neg
)

'''ENCODAGE D'UN POINT (X , Y) EN 32 OCTETS'''

def encode_point(point):
    if not isinstance(point, tuple):
        raise TypeError("Le point doit être un tuple.")

    if len(point) != 2:
        raise ValueError("Le point doit contenir deux coordonnées.")

    if not is_on_curve(point):
        raise ValueError("Le point doit appartenir à la courbe Ed25519.")
    if not is_on_curve(point):
        raise ValueError("Le point doit appartenir a la courbe Ed25519.")

    x, y = point

#recupere la partie de x : 0 -> pair  ,  1 -> impair
    
    bit_x = x % 2

# construire l'entier encode on mettant le bit de parité de x dans le bit de poids fort de y
# E = y + (bit_x * 2^ 255  ) 

    E = y + (bit_x * (1 << 255))

# Convertir l'entier encode en 32 octets avec l'ordre des octets "little-endian" (octet de poids faible en premier)
    encoded = E.to_bytes(32, byteorder="little")

    return encoded



'''RECUPERATION DE LA COORDONNEE X A PARTIR DE Y ET DU BIT DE PARITE DE X ,
   ON A BESOIN DANS LE DECODAGE D'UN POINT ENCODE'''
   
# on a la formule de la courbe : -x² + y² = 1 + d·x²·y²  donc  x² = (y² - 1) / (d·y² + 1) mod p

def recover_x(y, x_bit):

    if not is_integer(y) or not (0 <= y < P):
        return None

    if not is_integer(x_bit) or x_bit not in (0, 1):
        return None

    y2 = field_mul(y, y)
    
    numerateur = field_sub(y2, 1)
    
    denominateur = field_add(1, field_mul(D, y2))
    
    inverse = field_inv_euclid(denominateur)
    
    x2 = field_mul(numerateur, inverse)   #x² = (y² - 1) * (d·y² + 1)^(-1) mod p


#racine carrée de x² modulo p (si elle existe) pour obtenir x
    try:
        x = field_sqrt(x2)
    except ValueError:
        return None

# Verification du cas particulier x = 0
    if x == 0:
        if x_bit == 1:
            return None
        return 0

    # Choix de la racine ayant la bonne parite
    if x % 2 != x_bit:
        x = field_neg(x)

    return x



'''RECUPERATION D'UN POINT COMPLET (X , Y)'''

def recover_point(y, x_bit):
   
    x = recover_x(y, x_bit)

# Si aucune racine valide n'existe
    if x is None:
        return None
      
    point = (x, y)  
    
    if not is_on_curve(point):
        return None  

    return point
  
  
  
  
'''DECODAGE D'UN POINT ENCODE , CONVERTIR LES 32 OCTETS EN UN POINT (X , Y)'''

def decode_point(encoded):
    if not isinstance(encoded, (bytes, bytearray)):
            raise TypeError("L'encodage doit etre une suite d'octets.")
    
    if len(encoded) != 32:
        raise ValueError("L'encodage doit contenir exactement 32 octets.")

# Conversion des 32 octets en un entier
    E = int.from_bytes(encoded, byteorder="little")

    x_bit = E >> 255

    y = E & ((1 << 255) - 1)

    if y >= P:
        return None

    point = recover_point(y, x_bit)

    return point
  