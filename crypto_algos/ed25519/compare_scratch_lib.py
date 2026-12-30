import os
import time
import statistics
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from crypto_algos.ed25519 import (
    key_generation, signing, verification, eddsa_lib
)

# ==================================================
# 1. COMPARAISON DE COMPATIBILITE
# ==================================================

print("\n[1/3] Verification de la compatibilite...", flush=True)

N = 5
cles = signatures = verif_lib = verif_scratch = 0

for i in range(N):
    seed, pk = key_generation.generate_keypair()
    message = os.urandom(128)

    sig_scratch = signing.sign_message(seed, pk, message)
    sig_lib = eddsa_lib.sign(seed, message)

    cles += pk == eddsa_lib.public_from_seed(seed)
    signatures += sig_scratch == sig_lib
    verif_lib += eddsa_lib.verify(pk, message, sig_scratch)
    verif_scratch += verification.verify(pk, message, sig_lib)

    print(f"Test {i+1}/{N} termine", flush=True)

print(f"Cles publiques identiques : {cles}/{N}")
print(f"Signatures identiques : {signatures}/{N}")
print(f"Bibliotheque verifie scratch : {verif_lib}/{N}")
print(f"Scratch verifie bibliotheque : {verif_scratch}/{N}")


# ==================================================
# 2. MESURE DES PERFORMANCES
# ==================================================

print("\n[2/3] Mesure des performances...", flush=True)

def mesurer(fonction, repetitions):
    temps = []

    for _ in range(repetitions):
        debut = time.perf_counter()
        fonction()
        fin = time.perf_counter()

        temps.append((fin - debut) * 1000)

    return statistics.median(temps)


seed, pk = key_generation.generate_keypair()
message = os.urandom(128)

sig_scratch = signing.sign_message(seed, pk, message)
sig_lib = eddsa_lib.sign(seed, message)

operations = ["Generation des cles", "Signature", "Verification"]

fonctions_scratch = [
    key_generation.generate_keypair,
    lambda: signing.sign_message(seed, pk, message),
    lambda: verification.verify(pk, message, sig_scratch)
]

fonctions_lib = [
    eddsa_lib.generate_keypair,
    lambda: eddsa_lib.sign(seed, message),
    lambda: eddsa_lib.verify(pk, message, sig_lib)
]

temps_scratch = []
temps_lib = []

for i, operation in enumerate(operations):

    print(f"Mesure : {operation}...", flush=True)

    # Peu de repetitions pour le code from scratch
    t1 = mesurer(fonctions_scratch[i], 3)

    # Davantage de repetitions pour la bibliotheque
    t2 = mesurer(fonctions_lib[i], 100)

    temps_scratch.append(t1)
    temps_lib.append(t2)

    print(f"From scratch : {t1:.4f} ms")
    print(f"Bibliotheque : {t2:.4f} ms")
    print(f"Rapport : x{t1/t2:.2f}\n")


# ==================================================
# 3. GENERATION DU GRAPHIQUE
# ==================================================

print("[3/3] Generation du graphique...", flush=True)

positions = range(3)
largeur = 0.35

fig, ax = plt.subplots(figsize=(9, 5))

b1 = ax.bar(
    [i - largeur/2 for i in positions],
    temps_scratch,
    largeur,
    label="From scratch",
    color="#3498DB"
)

b2 = ax.bar(
    [i + largeur/2 for i in positions],
    temps_lib,
    largeur,
    label="Bibliotheque",
    color="#E67E22"
)

ax.bar_label(b1, fmt="%.3g")
ax.bar_label(b2, fmt="%.3g")

ax.set_xticks(list(positions))
ax.set_xticklabels(operations)
ax.set_ylabel("Temps median (ms)")
ax.set_title("Comparaison des performances Ed25519")
ax.set_yscale("log")
ax.legend()
ax.grid(axis="y", linestyle="--", alpha=0.4)

plt.tight_layout()
plt.savefig("comparaison_eddsa.png", dpi=300)
plt.close()

print("\nComparaison terminee !")
print("Graphique : comparaison_eddsa.png")