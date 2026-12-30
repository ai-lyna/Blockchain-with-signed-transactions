import json
import hashlib
import time
import statistics
import matplotlib.pyplot as plt

from crypto_algos.ECDSA import signature_ecdsa as ecdsa
from crypto_algos.ed25519 import signing, verification, key_generation as kg


# Nombre de repetitions
N = 3
REPETITIONS = 3

print("Debut du benchmark...", flush=True)


# FONCTION DE MESURE


def mesurer_temps(fonction, repetitions=REPETITIONS):
    temps = []

    for i in range(repetitions):
        debut = time.perf_counter()
        fonction(i)
        fin = time.perf_counter()

        temps.append((fin - debut) * 1000)

    return statistics.mean(temps)


# GENERATION DES CLES


print("\n1. Generation des cles...", flush=True)

temps_ecdsa_generation = mesurer_temps(
    lambda i: ecdsa.keygen()
)

temps_ed_generation = mesurer_temps(
    lambda i: kg.generate_keypair()
)

# Generation des cles utilisees pour les tests
cles_ecdsa = [ecdsa.keygen() for _ in range(N)]
cles_ed = [kg.generate_keypair() for _ in range(N)]

print("Generation terminee.", flush=True)


# SIGNATURE


print("\n2. Signature des transactions...", flush=True)

messages = [
    f"Transaction {i}".encode()
    for i in range(N)
]

signatures_ecdsa = [
    ecdsa.sign(cles_ecdsa[i][0], messages[i])
    for i in range(N)
]

signatures_ed = [
    signing.sign_message(
        cles_ed[i][0],
        cles_ed[i][1],
        messages[i]
    )
    for i in range(N)
]

temps_ecdsa_signature = mesurer_temps(
    lambda i: ecdsa.sign(
        cles_ecdsa[i][0],
        messages[i % N]
    )
)

temps_ed_signature = mesurer_temps(
    lambda i: signing.sign_message(
        cles_ed[i % N][0],
        cles_ed[i % N][1],
        messages[i % N]
    )
)

print("Signatures terminees.", flush=True)


#  VERIFICATION


print("\n3. Verification des signatures...", flush=True)

# Verification prealable
for i in range(N):
    assert ecdsa.verify(
        cles_ecdsa[i][1],
        messages[i],
        signatures_ecdsa[i]
    ), "Signature ECDSA invalide"

    assert verification.verify(
        cles_ed[i][1],
        messages[i],
        signatures_ed[i]
    ), "Signature Ed25519 invalide"

print("Toutes les signatures sont valides.", flush=True)

temps_ecdsa_verification = mesurer_temps(
    lambda i: ecdsa.verify(
        cles_ecdsa[i % N][1],
        messages[i % N],
        signatures_ecdsa[i % N]
    )
)

temps_ed_verification = mesurer_temps(
    lambda i: verification.verify(
        cles_ed[i % N][1],
        messages[i % N],
        signatures_ed[i % N]
    )
)

print("Verifications terminees.", flush=True)


# ==========================================
# 4. TAILLE DES CLES ET SIGNATURES
# ==========================================

tailles = {
    "ECDSA": {
        "Cle privee": 32,
        "Cle publique compressee": 33,
        "Signature": 64
    },
    "Ed25519": {
        "Cle privee (seed)": 32,
        "Cle publique": 32,
        "Signature": 64
    }
}


#  VALIDATION DES BLOCS

print("\n4. Preparation de la validation des blocs...", flush=True)


def encoder_transaction(transaction):

    type_sig, cle, message, signature = transaction

    if type_sig == "ECDSA":
        # Cle publique : deux coordonnees de 32 octets
        cle_bytes = (
            cle[0].to_bytes(32, "big")
            + cle[1].to_bytes(32, "big")
        )

        # Signature : r et s
        signature_bytes = (
            signature[0].to_bytes(32, "big")
            + signature[1].to_bytes(32, "big")
        )

        type_bytes = b"E"

    else:
        cle_bytes = bytes(cle)
        signature_bytes = bytes(signature)
        type_bytes = b"D"

    return (
        type_bytes
        + len(message).to_bytes(8, "big")
        + message
        + cle_bytes
        + signature_bytes
    )


def calculer_merkle(transactions):

    hashes = [
        hashlib.sha256(encoder_transaction(tx)).digest()
        for tx in transactions
    ]

    if not hashes:
        return None

    while len(hashes) > 1:

        if len(hashes) % 2 != 0:
            hashes.append(hashes[-1])

        hashes = [
            hashlib.sha256(
                hashes[i] + hashes[i + 1]
            ).digest()
            for i in range(0, len(hashes), 2)
        ]

    return hashes[0]


def valider_bloc(transactions, racine_attendue):

    racine = calculer_merkle(transactions)

    if racine != racine_attendue:
        return False

    for type_sig, cle, message, signature in transactions:

        if type_sig == "ECDSA":
            valide = ecdsa.verify(
                cle, message, signature
            )

        else:
            valide = verification.verify(
                cle, message, signature
            )

        if not valide:
            return False

    return True


transactions_ecdsa = [
    (
        "ECDSA",
        cles_ecdsa[i][1],
        messages[i],
        signatures_ecdsa[i]
    )
    for i in range(N)
]

transactions_ed = [
    (
        "EdDSA",
        cles_ed[i][1],
        messages[i],
        signatures_ed[i]
    )
    for i in range(N)
]

temps_blocs = {}

print("Mesure de validation des blocs...", flush=True)

for taille in [1, 2, 3]:

    bloc_ecdsa = transactions_ecdsa[:taille]
    bloc_ed = transactions_ed[:taille]

    bloc_mixte = [
        transactions_ecdsa[i] if i % 2 == 0
        else transactions_ed[i]
        for i in range(taille)
    ]

    # Racines attendues calculees avant le chronometrage
    racine_ecdsa = calculer_merkle(bloc_ecdsa)
    racine_ed = calculer_merkle(bloc_ed)
    racine_mixte = calculer_merkle(bloc_mixte)

    temps_blocs[str(taille)] = {

        "ECDSA": mesurer_temps(
            lambda i: valider_bloc(
                bloc_ecdsa, racine_ecdsa
            ),
            2
        ),

        "EdDSA": mesurer_temps(
            lambda i: valider_bloc(
                bloc_ed, racine_ed
            ),
            2
        ),

        "Mixte": mesurer_temps(
            lambda i: valider_bloc(
                bloc_mixte, racine_mixte
            ),
            2
        )
    }

print("Validation terminee.", flush=True)


# ==========================================
# 6. SAUVEGARDE DES RESULTATS
# ==========================================

print("\n5. Sauvegarde des resultats...", flush=True)

resultats = {
    "Temps moyens (ms)": {
        "ECDSA": {
            "Generation": temps_ecdsa_generation,
            "Signature": temps_ecdsa_signature,
            "Verification": temps_ecdsa_verification
        },
        "EdDSA": {
            "Generation": temps_ed_generation,
            "Signature": temps_ed_signature,
            "Verification": temps_ed_verification
        }
    },

    "Tailles (octets)": tailles,
    "Validation des blocs (ms)": temps_blocs
}

with open("resultats.json", "w") as fichier:
    json.dump(resultats, fichier, indent=4)



#  GRAPHIQUE DES PERFORMANCES


print("Creation du graphique des performances...", flush=True)

operations = [
    "Generation",
    "Signature",
    "Verification"
]

ecdsa_values = [
    temps_ecdsa_generation,
    temps_ecdsa_signature,
    temps_ecdsa_verification
]

ed_values = [
    temps_ed_generation,
    temps_ed_signature,
    temps_ed_verification
]

x = range(len(operations))
largeur = 0.35

plt.figure(figsize=(8, 5))

plt.bar(
    [i - largeur / 2 for i in x],
    ecdsa_values,
    largeur,
    label="ECDSA"
)

plt.bar(
    [i + largeur / 2 for i in x],
    ed_values,
    largeur,
    label="EdDSA"
)

plt.xticks(list(x), operations)
plt.ylabel("Temps moyen (ms)")
plt.title("Comparaison des performances")
plt.legend()
plt.tight_layout()
plt.savefig("performances.png")
plt.close()


#  GRAPHIQUE DE VALIDATION DES BLOCS


print("Creation du graphique de validation...", flush=True)

plt.figure(figsize=(8, 5))

for algorithme in ["ECDSA", "EdDSA", "Mixte"]:

    valeurs = [
        temps_blocs[str(n)][algorithme]
        for n in [1, 2, 3]
    ]

    plt.plot(
        [1, 2, 3],
        valeurs,
        marker="o",
        label=algorithme
    )

plt.xlabel("Nombre de transactions")
plt.ylabel("Temps moyen (ms)")
plt.title("Temps de validation des blocs")
plt.legend()
plt.tight_layout()
plt.savefig("validation_blocs.png")
plt.close()


# AFFICHAGE FINAL


print("\n===== RESULTATS EXPERIMENTAUX =====")

print("\nECDSA :")
print("Generation :", temps_ecdsa_generation, "ms")
print("Signature :", temps_ecdsa_signature, "ms")
print("Verification :", temps_ecdsa_verification, "ms")

print("\nEd25519 :")
print("Generation :", temps_ed_generation, "ms")
print("Signature :", temps_ed_signature, "ms")
print("Verification :", temps_ed_verification, "ms")

print("\nResultats sauvegardes dans resultats.json")
print("Graphiques generes avec succes.")