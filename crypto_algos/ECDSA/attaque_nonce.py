# attaque_nonce.py
# Démonstration de l'attaque par réutilisation du nonce en ECDSA :
# deux signatures faites avec le même k permettent de retrouver la clé privée.

from crypto_algos.ECDSA.modulaire import inverse_modulaire
from crypto_algos.ECDSA.secp256k1 import n, G, multiplication_scalaire
from crypto_algos.ECDSA.signature_ecdsa import keygen, sign, verify, hacher_message, nonce_aleatoire


def recuperer_cle_privee(Q, message1, signature1, message2, signature2):
    """Tente de retrouver la clé privée à partir de deux signatures publiques.
    Retourne d si l'attaque réussit, None sinon."""
    r1, s1 = signature1
    r2, s2 = signature2

    # Indice de réutilisation du nonce : les deux signatures ont la même valeur r
    if r1 != r2:
        return None
    r = r1

    e1 = hacher_message(message1)
    e2 = hacher_message(message2)

    # La forme low-s a pu remplacer s par n - s : on essaie les 4 combinaisons de signes
    for s1c in (s1, n - s1):
        for s2c in (s2, n - s2):
            # Différence des deux équations de signature : s1 - s2 = k^(-1) * (e1 - e2)
            denominateur = (s1c - s2c) % n
            if denominateur == 0:
                continue

            # Récupération du nonce : k = (e1 - e2) / (s1 - s2) mod n
            k = (e1 - e2) * inverse_modulaire(denominateur, n) % n
            if k == 0:
                continue

            # Contrôle : k doit redonner la valeur r publique
            point = multiplication_scalaire(k, G)
            if point is None or point[0] % n != r:
                continue

            # Récupération de la clé privée : d = (s1 * k - e1) / r mod n
            d = (s1c * k - e1) * inverse_modulaire(r, n) % n

            # Contrôle final : d doit redonner la clé publique connue
            if d != 0 and multiplication_scalaire(d, G) == Q:
                return d

    return None


if __name__ == "__main__":
    # ---------- Scénario 1 : utilisateur fautif (même nonce pour deux messages) ----------
    print("=== Scénario 1 : nonce réutilisé ===")
    d, Q = keygen()                              # clé de la victime (d est secrète)
    k_faute = nonce_aleatoire()                  # le nonce réutilisé par erreur

    msg1 = "Alice envoie 5 pièces à Bob"
    msg2 = "Alice envoie 7 pièces à Carole"
    sig1 = sign(d, msg1, k=k_faute)
    sig2 = sign(d, msg2, k=k_faute)

    print("r identique dans les deux signatures :", sig1[0] == sig2[0])

    # L'attaquant ne connaît que Q, les messages et les signatures (données publiques)
    d_retrouvee = recuperer_cle_privee(Q, msg1, sig1, msg2, sig2)
    print("Clé privée retrouvée :", d_retrouvee == d)
    assert d_retrouvee == d

    # Conséquence : l'attaquant peut forger une signature acceptée
    faux_msg = "Alice envoie 1000 pièces à Mallory"
    fausse_sig = sign(d_retrouvee, faux_msg)
    print("Signature forgée acceptée par verify :", verify(Q, faux_msg, fausse_sig))
    assert verify(Q, faux_msg, fausse_sig)

    # ---------- Scénario 2 : contre-mesure (nonce déterministe RFC 6979) ----------
    print()
    print("=== Scénario 2 : nonce RFC 6979 (comportement normal) ===")
    sig3 = sign(d, msg1)
    sig4 = sign(d, msg2)
    print("r identique dans les deux signatures :", sig3[0] == sig4[0])

    resultat = recuperer_cle_privee(Q, msg1, sig3, msg2, sig4)
    print("Clé privée retrouvée :", resultat is not None)
    assert resultat is None
