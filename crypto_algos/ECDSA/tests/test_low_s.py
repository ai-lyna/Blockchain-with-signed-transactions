# test_low_s.py
# Démonstration de la malléabilité de (r, s) et de la contre-mesure low-s.

from crypto_algos.ECDSA.secp256k1 import n
from crypto_algos.ECDSA.signature_ecdsa import keygen, sign, verify


d, Q = keygen()
msg = "Alice envoie 5 pièces à Bob"
r, s = sign(d, msg)

# Test 1 : toutes les signatures produites sont en forme low-s
for i in range(20):
    dd, QQ = keygen()
    rr, ss = sign(dd, "message " + str(i))
    assert ss <= n // 2
print("Test 1 réussi : sign produit toujours s <= n/2")

# Test 2 : la signature originale est acceptée
assert verify(Q, msg, (r, s))
print("Test 2 réussi : signature originale acceptée")

# Test 3 : la signature modifiée (r, n - s) est mathématiquement valide
assert verify(Q, msg, (r, n - s), exiger_low_s=False)
print("Test 3 réussi : (r, n-s) est aussi valide sans la règle low-s (malléabilité)")

# Test 4 : avec la règle low-s, la signature modifiée est rejetée
assert not verify(Q, msg, (r, n - s))
print("Test 4 réussi : (r, n-s) rejetée avec low-s")