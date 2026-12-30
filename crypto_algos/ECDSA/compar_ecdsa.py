import os
import time
import statistics
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from crypto_algos.ECDSA import signature_ecdsa as scratch
from crypto_algos.ECDSA import ecdsa_lib

# ==================================================
# 1. COMPARAISON DE COMPATIBILITE
# ==================================================

print("\n[1/3] Vérification de la compatibilité...", flush=True)

N = 5
cles = signatures = verif_lib = verif_scratch = 0

for i in range(N):
    d, Q = scratch.keygen()
    message = os.urandom(128)

    sig_scratch = scratch.sign(d, message)
    sig_lib = ecdsa_lib.sign(d, message)

    cles += Q == ecdsa_lib.public_from_private(d)
    signatures += sig_scratch == sig_lib
    verif_lib += ecdsa_lib.verify(Q, message, sig_scratch)
    verif_scratch += scratch.verify(Q, message, sig_lib)

    print(f"Test {i+1}/{N} terminé", flush=True)

print(f"Clés publiques identiques : {cles}/{N}")
print(f"Signatures identiques : {signatures}/{N}")
print(f"Bibliothèque vérifie scratch : {verif_lib}/{N}")
print(f"Scratch vérifie bibliothèque : {verif_scratch}/{N}")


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


d, Q = scratch.keygen()
message = os.urandom(128)

sig_scratch = scratch.sign(d, message)
sig_lib = ecdsa_lib.sign(d, message)

operations = ["Génération des clés", "Signature", "Vérification"]

fonctions_scratch = [
    scratch.keygen,
    lambda: scratch.sign(d, message),
    lambda: scratch.verify(Q, message, sig_scratch)
]

fonctions_lib = [
    ecdsa_lib.generate_keypair,
    lambda: ecdsa_lib.sign(d, message),
    lambda: ecdsa_lib.verify(Q, message, sig_lib)
]

temps_scratch = []
temps_lib = []

for i, operation in enumerate(operations):

    print(f"Mesure : {operation}...", flush=True)

    # Peu de répétitions pour le code from scratch
    t1 = mesurer(fonctions_scratch[i], 10)

    # Davantage de répétitions pour la bibliothèque
    t2 = mesurer(fonctions_lib[i], 100)

    temps_scratch.append(t1)
    temps_lib.append(t2)

    print(f"From scratch : {t1:.4f} ms")
    print(f"Bibliothèque : {t2:.4f} ms")
    print(f"Rapport : x{t1/t2:.2f}\n")


# ==================================================
# 3. GÉNÉRATION DU GRAPHIQUE
# ==================================================

print("[3/3] Génération du graphique...", flush=True)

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
    label="Bibliothèque",
    color="#E67E22"
)

ax.bar_label(b1, fmt="%.3g")
ax.bar_label(b2, fmt="%.3g")

ax.set_xticks(list(positions))
ax.set_xticklabels(operations)
ax.set_ylabel("Temps médian (ms)")
ax.set_title("Comparaison des performances ECDSA (secp256k1)")
ax.set_yscale("log")
ax.legend()
ax.grid(axis="y", linestyle="--", alpha=0.4)

plt.tight_layout()
plt.savefig("comparaison_ecdsa.png", dpi=300)
plt.close()

print("\nComparaison terminée !")
print("Graphique : comparaison_ecdsa.png")