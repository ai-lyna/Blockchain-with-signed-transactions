
"""
 CANAL AUXILIAIRE (TIMING) SUR LA MULTIPLICATION SCALAIRE

 1. Observation de la fuite dans double-and-add naif.
 2. Simulation de la recuperation de la cle privee
    lorsque le nonce est entierement revele.
 3. Utilisation d'une version plus securiser
 4. Comparaison des resultats et du nombre d'operations.

"""

import time
import secrets
import statistics
import os
import sys

racine_projet = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")
)

sys.path.insert(0, racine_projet)


from crypto_algos.ed25519 import key_generation
from crypto_algos.ed25519.parameters import L, POINT_BASE, NEUTRE
from crypto_algos.ed25519.curvePoint_operation import point_add
from crypto_algos.ed25519.signing import sign_message


'''MULTIPLICATION SCALAIRE AVEC UNE VULNERBILTE QUI 
   PEUT ETRE EXPLOITER PAR UNE TIMING ATTACK '''

def point_scalar_mult_naif(k, point):
    #Double-and-add : le nombre d'additions depend des bits de k

    resultat = NEUTRE
    courant = point
    compteur = 0

    while k > 0:

        if k % 2 == 1:   #le nombre d'operations depend donc de la valeur du scalaire.
            resultat = point_add(resultat, courant)
            compteur += 1

        courant = point_add(courant, courant)
        compteur += 1

        k //= 2

    return resultat, compteur


'''MESUSRER LE TEMPS D'EXECUTION '''

def mesurer_temps(k, point, repetitions=15):

    durees = []

    point_scalar_mult_naif(k, point)

    for _ in range(repetitions):

        debut = time.perf_counter_ns()

        point_scalar_mult_naif(k, point)

        fin = time.perf_counter_ns()

        durees.append(fin - debut)

    return statistics.median(durees) / 1_000_000


print("\n=== EXPERIENCE 1 : FUITE SUR LA VERSION NAIVE  ===\n")

print(
    f"{'Poids Hamming':>15} | "
    f"{'Longueur':>10} | "
    f"{'Operations':>12} | "
    f"{'Temps (ms)':>12}"
)

print("-" * 60)

for _ in range(8):

    r_test = secrets.randbelow(L)

    poids = bin(r_test).count("1")
    longueur = r_test.bit_length()

    _, compteur = point_scalar_mult_naif(r_test, POINT_BASE)

    duree = mesurer_temps(r_test, POINT_BASE)

    print(
        f"{poids:>15} | "
        f"{longueur:>10} | "
        f"{compteur:>12} | "
        f"{duree:>12.3f}"
    )

print("\nObservation : le nombre d'operations depend du scalaire.")
print("Le temps peut aussi varier, mais il reste sensible au bruit.")



''' SIMULATION DE LA RECUPERATION DE LA CLE PRIVEE'''

print("\n=== EXPERIENCE 2 : IMPACT DE LA FUITE DU NONCE ===\n")

seed, public_key = key_generation.generate_keypair()

message = b"Transaction 100 a lyn "

signature = sign_message(seed, public_key, message)

R_encoded = signature[:32]
S = int.from_bytes(signature[32:], "little")

# Recuperation du scalaire prive utilise par Ed25519
h = key_generation.sha512(seed)

h0 = h[:32]
prefix = h[32:]

a_original = int.from_bytes(
    key_generation.clamp_scalar(h0), "little"
) % L

# Calcul du nonce reel de cette signature
r_reel = int.from_bytes(
    key_generation.sha512(prefix + message), "little"
) % L

# Hypothese : le canal auxiliaire revele completement r
r_fuite = r_reel

# Calcul de k
k = int.from_bytes(
    key_generation.sha512(R_encoded + public_key + message),
    "little"
) % L

# Recuperation du scalaire prive :
# S = r + k*a (mod L)
# a = (S-r) * inverse(k) (mod L)

a_recupere = (
    (S - r_fuite) * pow(k, -1, L)
) % L

print("Nonce entierement revele :", r_fuite == r_reel)
print("Scalaire prive recupere :", a_recupere == a_original)



'''VERSION PLUS SECURISE POUR LA MULT SCALAIRE'''

def point_scalar_mult_ladder(k, point, nb_bits=253):

    """
    Montgomery ladder pedagogique.

    Pour chaque bit :
      - une addition de points ;
      - un doublement de point.
    """

    if not (0 <= k < L):
        raise ValueError("Le scalaire doit appartenir a [0, L-1].")

    R0 = NEUTRE
    R1 = point

    compteur = 0

    for i in range(nb_bits - 1, -1, -1):

        bit = (k >> i) & 1

        if bit == 0:

            R1 = point_add(R0, R1)
            R0 = point_add(R0, R0)

        else:

            R0 = point_add(R0, R1)
            R1 = point_add(R1, R1)

        compteur += 2

    return R0, compteur


'''COMPARISON DES DEUX METHODE (vul vs securise)'''

print("\n=== EXPERIENCE 3 : COMPARAISON DES DEUX METHODES ===\n")

print(
    f"{'Poids Hamming':>15} | "
    f"{'Naif':>10} | "
    f"{'Ladder':>10} | "
    f"{'Memes resultats':>17}"
)

print("-" * 62)

for _ in range(8):

    r_test = secrets.randbelow(L)

    poids = bin(r_test).count("1")

    resultat_naif, compteur_naif = point_scalar_mult_naif(
        r_test, POINT_BASE
    )

    resultat_ladder, compteur_ladder = point_scalar_mult_ladder(
        r_test, POINT_BASE
    )

    identiques = resultat_naif == resultat_ladder

    print(
        f"{poids:>15} | "
        f"{compteur_naif:>10} | "
        f"{compteur_ladder:>10} | "
        f"{str(identiques):>17}"
    )



