import key_generation 
from point_operation import *
from parameters import *
from encoding_decoding import decode_point
from curvePoint_operation import is_on_curve

def verify(public_key,message,signature):
    """Fonction de verification d'une signature avec la cle publique et le message."""
    #verfier les tailles de la cle publique et de la signature
    if(len(public_key) != 32 or len(signature) != 64):
        return False
    R_bytes = signature[:32]  # Extraire les 32 premiers octets de la signature pour obtenir r_encoded
    S_bytes = signature[32:]  # Extraire les 32 derniers octets de la signature pour obtenir S_encoded

    try:
        A_POINT = decode_point(public_key)  # Convertir la cle publique en point A_POINT
        R_POINT = decode_point(R_bytes)  # Convertir r_encoded en point R_POINT
    except ValueError:
        return False  # Retourner False si la conversion echoue (cle publique ou signature invalide)

    S= int.from_bytes(S_bytes, 'little')  # Convertir S_encoded en entier en utilisant l'ordre des octets little-endian
    if not( 0 <= S < L):
        return False

    k = key_generation.sha512(R_bytes + public_key + message)  # Hashage de la concatenation de r_encoded, public_key et du message avec sha512
    k = int.from_bytes(k, 'little') % L  # Convertir k en entier en utilisant l'ordre des octets little-endian et prendre le modulo L

    left = point_scalar_mult(S,POINT_BASE) # Calculer le point gauche en multipliant le point de base par S
    kA = point_scalar_mult(k,A_POINT)  # Calculer le point kA en multipliant le point A_POINT par k
    right = point_add(R_POINT,kA)  # Calculer le point droit en ajout

    return is_on_curve(left,right)  # Retourner True si les points gauche et droit sont egaux, sinon False