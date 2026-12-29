# test_ecdsa.py
# Tests de vérification de la courbe secp256k1.

from crypto_algos.ECDSA.modulaire import inverse_modulaire
from crypto_algos.ECDSA.secp256k1 import p, n, G, est_sur_courbe, addition_points, multiplication_scalaire

# Test 1 : inverse modulaire
assert (inverse_modulaire(7, p) * 7) % p == 1
print("Test 1 réussi : inverse modulaire correct")

# Test 2 : le point de base appartient à la courbe
assert est_sur_courbe(G)
print("Test 2 réussi : G est sur la courbe")

# Test 3 : 2G calculé par doublement et par multiplication scalaire
assert addition_points(G, G) == multiplication_scalaire(2, G)
print("Test 3 réussi : G + G = 2G")

# Test 4 : valeur connue de 2G (valeur publique de secp256k1)
x2G = 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
assert multiplication_scalaire(2, G)[0] == x2G
print("Test 4 réussi : 2G conforme à la valeur connue")

# Test 5 : n * G doit donner le point à l'infini
assert multiplication_scalaire(n, G) is None
print("Test 5 réussi : n*G = point à l'infini")

# Test 6 : (n-1) * G = -G
x, y = G
assert multiplication_scalaire(n - 1, G) == (x, (-y) % p)
print("Test 6 réussi : (n-1)*G = -G")

# Test 7 : tous les résultats restent sur la courbe
assert est_sur_courbe(multiplication_scalaire(123456789, G))
print("Test 7 réussi : résultat sur la courbe")