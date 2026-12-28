"""
ici on a devlopper un scenario d'attaque par faute  , de base c'est une attaque physique 
dans le bute de perturber l'execution du code de ed25519 dans diff niveau 
(soit dans la signature , la creaction de nonce , creation de cle...) . on a choisit
de simuler le cas ou l'attaquant perturbe la nonce physiquement (par exemple avec laser ) 
on a supposer que l'attquant a forcer le registre de la nonce a zero.

dans ce cas on a juste besoin d'une seul signature pour recupere la cle prive.
  

"""
import os
import sys

racine_projet = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")
)

sys.path.insert(0, racine_projet)

from crypto_algos.ed25519 import key_generation
from crypto_algos.ed25519.parameters import L, POINT_BASE, NEUTRE
from crypto_algos.ed25519.curvePoint_operation import point_scalar_mult
from crypto_algos.ed25519.encoding_decoding import encode_point
from crypto_algos.ed25519.signing import sign_message
from crypto_algos.ed25519.verification import verify


'''SIGNATURE SOUS FORCE DE METRE r=0 '''

def sign_with_zero_nonce_fault(seed, public_key, message):
    h = key_generation.sha512(seed)
    h0 = h[:32]
    a = int.from_bytes(key_generation.clamp_scalar(h0), 'little')

    r_faut = 0      #ici on pose r=0juste pour la simulation pour que le vrai calcul r = H(prefix||message) mod L n'aboutit jamais 
    R_faut = NEUTRE                       # 0 * B = point neutre
    R_encoded = encode_point(R_faut)

    k = int.from_bytes(
        key_generation.sha512(R_encoded + public_key + message), 'little'
    ) % L

    S = (r_faut + k * a) % L              # S = k*a mod L
    return R_encoded + S.to_bytes(32, 'little')
  

'''RECUPERAZION DE LA CLE PRIVE , ICI UNE SEUL SIGNATURE SUFFIT CONTRAIREMENT A ATTAQUE PAR UTILISATION '''

def recover_private_key_from_zero_nonce(public_key, message, signature_faulty):
    R_encoded = signature_faulty[:32]
    S = int.from_bytes(signature_faulty[32:], 'little')

    k = int.from_bytes(
        key_generation.sha512(R_encoded + public_key + message), 'little'
    ) % L

    if k == 0:
        return None  # cas degenere, improbable (hash = 0 mod L)

    a = (S * pow(k, L - 2, L)) % L
    return a



'''REALISTION DES EXPERIENCE'''

seed, public_key = key_generation.generate_keypair()
message = b" transaction 100 a lyn "

h0 = key_generation.sha512(seed)[:32]
a_original = int.from_bytes(key_generation.clamp_scalar(h0), 'little') % L

print("=== Signature normal avec notre implementation (reference) ===")
sig_normal = sign_message(seed, public_key, message)
print("Signature normale valide :", verify(public_key, message, sig_normal))


print("\n=== Signature sous la faute simuler (nonce force a 0) ===")
sig_faut = sign_with_zero_nonce_fault(seed, public_key, message)
print("Signature fautee valide :", verify(public_key, message, sig_faut))
print("R encode = point neutre :",
      sig_faut[:32] == encode_point(NEUTRE))


print("\n=== Recuperation de la cle prive avec une seul signature  ===")
a_recovered = recover_private_key_from_zero_nonce(public_key, message, sig_faut)
print("Cle privee recuperee == vraie cle privee :", a_recovered == a_original)