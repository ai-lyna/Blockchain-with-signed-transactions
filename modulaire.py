# modulaire.py
# Arithmétique modulaire : calcul de l'inverse modulaire.

def inverse_modulaire(a, m):
    """Retourne l'inverse de a modulo m (algorithme d'Euclide étendu)."""
    a = a % m
    if a == 0:
        raise ValueError("Zéro n'a pas d'inverse modulaire")

    # Initialisation des restes et des coefficients
    r_prec, r = m, a
    t_prec, t = 0, 1

    # On répète la division euclidienne jusqu'à obtenir un reste nul
    while r != 0:
        q = r_prec // r
        r_prec, r = r, r_prec - q * r
        t_prec, t = t, t_prec - q * t

    # Le dernier reste non nul doit valoir 1 (sinon a et m ne sont pas premiers entre eux)
    if r_prec != 1:
        raise ValueError("L'inverse n'existe pas")

    return t_prec % m