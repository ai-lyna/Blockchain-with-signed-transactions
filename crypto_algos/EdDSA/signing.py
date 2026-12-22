from . import key_generation
from .curvePoint_operation import point_scalar_mult
from .parameters import *
from .encoding_decoding import encode_point

seed , public_key= key_generation.generate_keypair() # recupere la seed generee dans key_generation.py

#message doit etre en bytes
def sign_message(seed,public_key,message):
    """Fonction de signature d'un message avec la cle privee et la cle publique."""
    h = key_generation.sha512(seed) # hashage de la seed avec sha512
    
    h0 = h[:32] # cles 32 premiers octets du hachage utilise pour la cle privee
    prefix = h[32:] # cles 32 derniers octets du hachage utilise pour la nonce derterministe (secret )

    h0_bytes = key_generation.clamp_scalar(h0) #convertir en bytearray pour pouvoir modifier les bits et ajuster les bits de h0 pour obtenir une cle privee valide
    a= int.from_bytes(h0_bytes, 'little')  # Convertir en entier en utilisant l'ordre des octets little-endian

    r_hah = key_generation.sha512(prefix + message) # hashage de la concatenation de prefix et du message avec sha512
    r = int.from_bytes(r_hah, 'little') % L # Convertir en entier en utilisant l'ordre des octets little-endian et prendre le modulo L

    R = point_scalar_mult(r, POINT_BASE)  # Multiplier le point de base par la nonce r pour obtenir le point R
    r_encoded = encode_point(R)  # Convertir le point R en bytes pour l'inclure dans la signature

    k = key_generation.sha512(r_encoded + public_key + message) # hashage de la concatenation de r_encoded, public_key et du message avec sha512
    k = int.from_bytes(k, 'little') % L  # Convertir k en entier en utilisant l'ordre des octets little-endian et prendre le modulo L
    
    S = (r+k*a) % L  # Calculer S en utilisant la formule S = (r + k * a) mod L
    S_encoded = S.to_bytes(32, 'little')  # Convertir S en bytes 
    
    signature = r_encoded + S_encoded  # Concatenation de r_encoded et S_encoded pour former la signature

    return signature
