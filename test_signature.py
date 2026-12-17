# test_signature.py
# Tests de la génération de clés, de la signature et de la vérification.

from secp256k1 import n, G, est_sur_courbe, multiplication_scalaire
from signature_ecdsa import keygen, sign, verify

# Test 1 : la clé publique est bien sur la courbe et vaut d*G
d, Q = keygen()
assert 1 <= d < n
assert est_sur_courbe(Q) and Q == multiplication_scalaire(d, G)
print("Test 1 réussi : clés correctes")

# Test 2 : une signature valide est acceptée
msg = "Alice envoie 5 pièces à Bob"
sig = sign(d, msg)
assert verify(Q, msg, sig)
print("Test 2 réussi : signature valide acceptée")

# Test 3 : un message modifié est rejeté
assert not verify(Q, "Alice envoie 500 pièces à Bob", sig)
print("Test 3 réussi : message modifié rejeté")

# Test 4 : une autre clé publique est rejetée
d2, Q2 = keygen()
assert not verify(Q2, msg, sig)
print("Test 4 réussi : mauvaise clé publique rejetée")

# Test 5 : une signature modifiée est rejetée
r, s = sig
assert not verify(Q, msg, (r, (s + 1) % n))
assert not verify(Q, msg, (0, s)) and not verify(Q, msg, (r, 0))
print("Test 5 réussi : signature modifiée rejetée")

# Test 6 : 20 signatures aléatoires, toutes valides
for i in range(20):
    dd, QQ = keygen()
    mm = "message numéro " + str(i)
    assert verify(QQ, mm, sign(dd, mm))
print("Test 6 réussi : 20 signatures aléatoires valides")

# Test 7 : avec un nonce imposé, r est bien l'abscisse de k*G
k = 123456789
r, s = sign(d, msg, k)
assert r == multiplication_scalaire(k, G)[0] % n
assert verify(Q, msg, (r, s))
print("Test 7 réussi : nonce imposé correct")