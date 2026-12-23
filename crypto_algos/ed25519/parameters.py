"""paramètres de la courbe Ed25519"""

# p un nombre premier (la taille du corps fini Fp)
P = 2**255 - 19

# Paramètre de la courbe Edwards tordue : -x² + y² = 1 + d·x²·y²
D = (-121665 * pow(121666, P - 2, P)) % P

# Ordre du sous-groupe premier engendré par B
L = 2**252 + 27742317777372353535851937790883648493

# Point de base (générateur du sous-groupe d'ordre L)
Bx = 15112221349535400772501151409588531511454012693041857206046113283949847762202
By = 46316835694926478169428394003475163141307993866256225615783033603165251855960
POINT_BASE = (Bx, By)

# element neutre du groupe
NEUTRE = (0, 1)

# ordre total de la courbe = 8·L
COFACTEUR = 8

# Racine carrée de -1 modulo P (utile pour le décodage)
SQRT_M1 = pow(2, (P - 1) // 4, P)

# Taille d'un point encodé (octets)
POINT_SIZE = 32