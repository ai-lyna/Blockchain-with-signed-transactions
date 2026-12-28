"""
ici on a simuler l'attaque par bias attack (le faite que l'attaquant peut connetre une partie de la nonce )
il peut apres utiliser plusieurs possiblite pour avoir la nonce complet .

dans ce cas apres la creaction de la nonce on forcer les bits du poit fort a zero 
"""
import os
import sys

racine_projet = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")
)

sys.path.insert(0, racine_projet)

from crypto_algos.ed25519 import key_generation
from crypto_algos.ed25519.parameters import L, POINT_BASE
from crypto_algos.ed25519.curvePoint_operation import point_scalar_mult
from crypto_algos.ed25519.encoding_decoding import encode_point
from crypto_algos.ed25519.signing import sign_message


'''SIGNATURE AVEC UNE NONCE BIAISIE (ON A FORCE LES BITS DE POIDS FOR A 0)'''

def sign_with_biased_nonce(seed, public_key, message, l_bits):
    h = key_generation.sha512(seed)
    h0, prefix = h[:32], h[32:]
    a = int.from_bytes(key_generation.clamp_scalar(h0), 'little')

    r_normal = int.from_bytes(key_generation.sha512(prefix + message), 'little') % L

    
    r_biased = r_normal & ((1 << l_bits) - 1)   # conserve les 16 bits de poids faible et met tous les autres bits a 0

    R = point_scalar_mult(r_biased, POINT_BASE)
    R_encoded = encode_point(R)

    k = int.from_bytes(
        key_generation.sha512(R_encoded + public_key + message), 'little'
    ) % L

    S = (r_biased + k * a) % L
    return R_encoded + S.to_bytes(32, 'little')



'''RECUPERATION DE LA CLE PRIVE  PAR MEET-IN-THE MIDDLE'''

def recover_key_from_biased_nonces(public_key, message1, signature1,
                                    message2, signature2, l_bits):
  
    R1_encoded, R2_encoded = signature1[:32], signature2[:32]
    S1 = int.from_bytes(signature1[32:], 'little')
    S2 = int.from_bytes(signature2[32:], 'little')

    k1 = int.from_bytes(
        key_generation.sha512(R1_encoded + public_key + message1), 'little'
    ) % L
    k2 = int.from_bytes(
        key_generation.sha512(R2_encoded + public_key + message2), 'little'
    ) % L

    k1_inv = pow(k1, L - 2, L)   #pour calculer a=(S1-r1)k1^(-1)
    k2_inv = pow(k2, L - 2, L)   #pour calculer a=(S2-r2)k2^(-1)
    #ici l'attaquant ne connait pas r1 et r1 mais connais une partie donc il peut essayer tout les possibilte 


    #on fair la recherche meet in the middle 
    table = {}         
    for r1 in range(1 << l_bits):
        a_candidat = ((S1 - r1) * k1_inv) % L  #pour chaque poss on calcule une cle 
        table[a_candidat] = r1    #enregistre dans la table 


    #on fait le meme clacule de cle avec l 2eme signature et on cherche les colision la table
    for r2 in range(1 << l_bits):
        a_candidat = ((S2 - r2) * k2_inv) % L #
        if a_candidat in table:
            return a_candidat, table[a_candidat], r2

    return None, None, None



'''PARTIE D'APPLICATION'''

L_BITS = 16  # 16 bits conserves dans le nonce

seed, public_key = key_generation.generate_keypair()

# Cle privee originale : utilisee uniquement pour les tests
h0 = key_generation.sha512(seed)[:32]
a_original = int.from_bytes(
    key_generation.clamp_scalar(h0), 'little'
) % L

message1 = b"Transaction 100 a serine"
message2 = b"Transaction: 200 a halla"

print("=== SIMULATION D'UNE ATTAQUE PAR BIAIS DU NONCE ===")
print(f"Biais applique : r < 2^{L_BITS}")
print(f"Nombre de possibilites des nonces : {2**L_BITS}")

# Generation de deux signatures avec des nonces biaises
sig1 = sign_with_biased_nonce(seed, public_key, message1, L_BITS)
sig2 = sign_with_biased_nonce(seed, public_key, message2, L_BITS)

print("\n=== TENTATIVE DE RECUPERATION DE LA CLE PRIVEE ===")

a_recovered, r1_found, r2_found = recover_key_from_biased_nonces(
    public_key, message1, sig1, message2, sig2, L_BITS
)

if a_recovered is not None:
    print(" Cle candidate trouvee !")
    print(" Nonce 1 retrouve :", r1_found)
    print(" Nonce 2 retrouve :", r2_found)
else:
    print("[-] Aucune cle candidate trouvee.")

print("\n=== VERIFICATION DE LA CLE PRIVEE RECUPEREE ===")

if a_recovered is not None:

    # Reconstruction de la cle publique avec la cle candidate
    public_key_recovered = encode_point(
        point_scalar_mult(a_recovered, POINT_BASE)
    )

    # Comparaison avec la cle publique connue
    if public_key_recovered == public_key:
        print("Attaque reussie : cle privee retrouvee !")
        print("La cle candidate correspond a la cle publique.")

        # Comparaison supplementaire pour le test experimental
        print("Correspondance avec la vraie cle :", a_recovered == a_original)
    else:
        print("La cle candidate est incorrecte.")

else:
    print("Aucune cle candidate retrouvee.")
