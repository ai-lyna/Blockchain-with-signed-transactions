import secrets #generateur de nombres aleatoires cryptographiquement sécurises
import hashlib #pour le hachage cryptographique
from .parameters import *
from .curvePoint_operation import point_scalar_mult
from .encoding_decoding import encode_point
def generate_seed():
    """valeur secrete initiale  differente a chaque execution du programme. """
    return secrets.token_bytes(32)
    

def sha512(data):
    """Fonction de hachage SHA-512."""
    """sha512(data) applique le hachage SHA-512 a data."""
    """.digest() return les octet du hachage"""
    return hashlib.sha512(data).digest() #result en binaire 


def clamp_scalar(h0):
    """Fonction de clamp pour la cle privee."""
    """clamp_scalar(h0) ajuste les bits de h0 pour obtenir une cle privee valide."""
    if not isinstance(h0, (bytes, bytearray)):
        raise TypeError("h0 doit etre une suite d'octets.")

    if len(h0) != 32:
        raise ValueError("h0 doit contenir exactement 32 octets.")
    
    h0_byte = bytearray(h0)  # Convertir en bytearray pour pouvoir modifier les bits
    h0_byte[0] &= 248  # Mettre a zero les 3 derniers bits du premier octet
    h0_byte[31] &= 127  # Mettre a zero le bit le plus significatif du dernier octet
    h0_byte[31] |= 64   # Mettre a un le deuxième bit le plus significatif du dernier octet
    return bytes(h0_byte)


def generate_keypair():
    seed = generate_seed() # recupere la seed generee dans key_generation.py
    h = sha512(seed) # hashage de la seed avec sha512
    h0 = h[:32] # cles 32 premiers octets du hachage utilise pour la cle privee
    prefix = h[32:] # cles 32 derniers octets du hachage utilise pour la nonce derterministe (secret )

    h0_bytes = clamp_scalar(h0) #convertir en bytearray pour pouvoir modifier les bits et ajuster les bits de h0 pour obtenir une cle privee valide
    a= int.from_bytes(h0_bytes, 'little')  # Convertir en entier en utilisant l'ordre des octets little-endian
    A = point_scalar_mult(a,POINT_BASE)  # Multiplier le point de base par la cle privee a pour obtenir le point A
    public_key = encode_point(A)  # Convertir le point A en bytes pour la cle publique
    return seed, public_key  # Retourner la seed et la cle publique