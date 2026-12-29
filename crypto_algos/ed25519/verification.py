from . import key_generation 
from .curvePoint_operation import is_on_curve, point_scalar_mult, point_add ,point_mul_cofactor, is_in_prime_subgroup, is_small_order
from .parameters import POINT_BASE, L

from .encoding_decoding import decode_point

def verify(public_key,message,signature):
    """Fonction de verification d'une signature avec la cle publique et le message."""
    #verifier les types des arguments
    if not isinstance(public_key,(bytes, bytearray)):
        raise TypeError("La cle publique doit etre une suite d'octets.")
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("Le message doit etre une suite d'octets.")
    if not isinstance(signature, (bytes, bytearray)):
        raise TypeError("La signature doit etre une suite d'octets.")

    public_key = bytes(public_key)  # Convertir public_key en bytes si ce n'est pas déjà le cas
    message = bytes(message)  # Convertir message en bytes si ce n'est pas déjà le cas
    signature = bytes(signature)  # Convertir signature en bytes si ce n'est pas déjà le cas

    
    #verfier les tailles de la cle publique et de la signature
    if(len(public_key) != 32 or len(signature) != 64):
        return False
    R_bytes = signature[:32]  # Extraire les 32 premiers octets de la signature pour obtenir r_encoded
    S_bytes = signature[32:]  # Extraire les 32 derniers octets de la signature pour obtenir S_encoded

    try:
        A_POINT = decode_point(public_key)  # Convertir la cle publique en point A_POINT
        R_POINT = decode_point(R_bytes)  # Convertir r_encoded en point R_POINT
    except( ValueError , TypeError,ZeroDivisionError):
        return False  # Retourner False si la conversion echoue (cle publique ou signature invalide)

    #verfier que le decodage a reussi et que les points sont sur la courbe
    if A_POINT is None or R_POINT is None :
        return False
    if not is_on_curve(A_POINT) or not is_on_curve(R_POINT):
        return False

    # Vérifier que les points appartiennent au sous-groupe d'ordre L
    if not is_in_prime_subgroup(A_POINT):
        return False

    if not is_in_prime_subgroup(R_POINT):
        return False

    # Rejeter les points de petit ordre
    if is_small_order(A_POINT) or is_small_order(R_POINT):
        return False
    #decoder S_encoded en entier et verifier qu'il est dans l'intervalle [0,L)
    
    S= int.from_bytes(S_bytes, 'little')  # Convertir S_encoded en entier en utilisant l'ordre des octets little-endian
    if not( 0 <= S < L):
        return False

    k = key_generation.sha512(R_bytes + public_key + message)  # Hashage de la concatenation de r_encoded, public_key et du message avec sha512
    k = int.from_bytes(k, 'little') % L  # Convertir k en entier en utilisant l'ordre des octets little-endian et prendre le modulo L

    

    try:
        left = point_scalar_mult(S,POINT_BASE) # Calculer le point gauche en multipliant le point de base par S
        kA = point_scalar_mult(k,A_POINT)  # Calculer le point kA en multipliant le point A_POINT par k
        right = point_add(R_POINT,kA)  # Calculer le point droit en ajout
        left = point_mul_cofactor(left)  # Multiplier le point gauche par le cofacteur
        right = point_mul_cofactor(right)  # Multiplier le point droit par le cofacteur
    except (ValueError, TypeError, ZeroDivisionError):
        return False  # Retourner False si la multiplication par le cofacteur échoue
    return left == right 