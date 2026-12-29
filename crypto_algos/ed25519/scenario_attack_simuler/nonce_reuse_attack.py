'''
ici on a develloper un scenarion d'attque dans le cas de vulnerabilite de la réutilisation 
d'un nonce pour la signature de deux message différents.

on a d'abord simuler une implémentation défectueuse qui réutilise le même nonce afin de montere la possibilite
de récupérer le scalaire privé .

puis on a réalise un second test avec l'implémentation normale d'Ed25519 (qu'on a deja fait) pour vérifier que 
cette récupération n'est pas possible lorsque chaque message utilise son nonce déterministe.

donc on a monterer le cas de reussite et le cas d'echec

'''
import hashlib
import sys
import os
import secrets

racine_projet = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")
)

sys.path.insert(0, racine_projet)

from crypto_algos.ed25519 import key_generation
from crypto_algos.ed25519.parameters import L, POINT_BASE
from crypto_algos.ed25519.curvePoint_operation import point_scalar_mult
from crypto_algos.ed25519.encoding_decoding import encode_point
from crypto_algos.ed25519.signing import sign_message
from crypto_algos.ed25519.verification import verify
from crypto_algos.ed25519.field_arithmetic import _inv_euclid


''' CREATION D'UNE SIGNATURE AVCE UN NONCE FORCE'''
def sign_with_forced_nonce(seed, public_key, message, forced_r):

    h = key_generation.sha512(seed) # On calcule SHA-512 de la graine secrète -> 64octets
    h0 = h[:32]                     # récupère les 32 premiers octets du résultat

    a = int.from_bytes(
        key_generation.clamp_scalar(h0), "little" #la fonction clamp_scalar est deja developper dans key_generation
    )
    
    r = forced_r % L                #imposer une nonce pour l'utiliser deux fois (r1=r2)
    R = point_scalar_mult(r, POINT_BASE) # R=[r]B
    R_encoded = encode_point(R)          # encoder en 32 octets

    k = int.from_bytes(                  # k= H (R || A || message) mod L
        hashlib.sha512(R_encoded + public_key + message).digest(),
        "little"
    ) % L

    S = (r + k * a) % L

    return R_encoded + S.to_bytes(32, "little") #la signature


'''RECUPERATION DU SCALAIRE PRIVE , on veux retrouver le scalaire privé 
   à partir de deux signatures utilisant le même nonce
   a = (S1-S2)(k1-k2)^-1 '''

def recover_private_scalar(public_key, message1, signature1,
                           message2, signature2):

    R1 = signature1[:32]  #extraire R de la signature (les 32 premiers octets)
    R2 = signature2[:32]

    S1 = int.from_bytes(signature1[32:], "little") #extraire S de la signature (les 32 dernierss octets) et la transformer en entier 
    S2 = int.from_bytes(signature2[32:], "little")

    if R1 != R2:         # Verifier que les deux signatures utilisent le meme nonce 
        return None      # R=[r]B  , B est cst donc R depend de r 

    k1 = int.from_bytes( #recalculer k1
        hashlib.sha512(R1 + public_key + message1).digest(),
        "little"
    ) % L

    k2 = int.from_bytes( #recalculer k2
        hashlib.sha512(R2 + public_key + message2).digest(),
        "little"
    ) % L

    difference = (k1 - k2) % L

    if difference == 0:   #il faut la que diff n'egale pas a zero pour pouvoir calculer inv modulaire
        return None

    inverse = _inv_euclid(difference, L)

    a_recovered = ((S1 - S2) * inverse) % L #Recuperation du scalaire prive modulo L
                                            # a = (S1-S2)(k1-k2)^-1
    return a_recovered


'''RECUPERER LE SCALAIRE PRIVE OROGINAL ,cette fonction sert uniquement
   a verfier si notre attaque a reussi'''

def get_original_scalar(seed):

    h = key_generation.sha512(seed)
    h0 = h[:32]

    a = int.from_bytes(
        key_generation.clamp_scalar(h0), "little"
    )

    return a % L



''' Maintenant que les fonctions sont définies, nous allons les utiliser
  pour réaliser les deux expériences (SUCCE et ECHEC) '''


print(" ATTAQUE PAR REUTILISATION DU NONCE")

#generation de cles avec la focntion generate keypar deja devlopper dans key_generation 
seed, public_key = key_generation.generate_keypair()

message1 = b"transaction 100 a lyn "
message2 = b"transaction 200 a manel"

a_original = get_original_scalar(seed)


# CAS 1 : VERSION DEFECTUEUSE (CAS DE SUCCE de l'attaque)

print("\n\n==Le cas de vulnerabilte de réutilisation du nonce==")

forced_r = secrets.randbelow(L - 1) + 1 # Choisir un nonce non nul

# Signer les deux messages avec le meme nonce
sig1 = sign_with_forced_nonce(
    seed, public_key, message1, forced_r
)

sig2 = sign_with_forced_nonce(
    seed, public_key, message2, forced_r
)

# Comparer les valeurs R
same_R = sig1[:32] == sig2[:32]
print("Meme R dans les deux signatures :", same_R)

# Recuperer le scalaire prive
a_recovered = recover_private_scalar(
    public_key, message1, sig1, message2, sig2
)

if a_recovered is not None:

    print("Scalaire prive retrouve :", a_recovered == a_original)

    if a_recovered == a_original:
        print("RESULTAT : ATTAQUE REUSSIE.")
    else:
        print("RESULTAT : ECHEC DE LA RECUPERATION.")

else:
    print("RESULTAT : ATTAQUE NON APPLICABLE.")

print("Signature 1 valide :", verify(public_key, message1, sig1))
print("Signature 2 valide :", verify(public_key, message2, sig2))

# CAS 2 : IMPLEMENTATION NORMALE ED25519

print("\n\n==Le cas de ed25519 normal (nonce deterministe )==")

# Utiliser la vraie fonction de signature du projet
sig1_normal = sign_message(seed, public_key, message1)
sig2_normal = sign_message(seed, public_key, message2)

# Comparer les valeurs R
same_R_normal = sig1_normal[:32] == sig2_normal[:32]

print("Meme R dans les deux signatures :", same_R_normal)

# Tenter la meme attaque
a_recovered_normal = recover_private_scalar(
    public_key,
    message1, sig1_normal,
    message2, sig2_normal
)

print("Attaque applicable :", a_recovered_normal is not None)

if a_recovered_normal is None:
    print("RESULTAT : ATTAQUE ECHOUEE.")
    print("Le meme nonce n'a pas ete reutiliser.")
else:
    print("Scalaire retrouve == scalaire original :",
          a_recovered_normal == a_original)
    
print("Signature 1 valide :", verify(public_key, message1, sig1_normal))
print("Signature 2 valide :", verify(public_key, message2, sig2_normal))