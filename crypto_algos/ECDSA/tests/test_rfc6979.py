# test_rfc6979.py
# Tests du nonce déterministe RFC 6979.

import hashlib
from crypto_algos.ECDSA.rfc6979 import rfc6979_k
from crypto_algos.ECDSA.secp256k1 import n
from crypto_algos.ECDSA.signature_ecdsa import keygen, sign, verify, hacher_message

# Test 1 : vecteur officiel de la RFC 6979 (annexe A.2.5, courbe P-256, SHA-256, message "sample")
n_p256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
x_p256 = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
e = int.from_bytes(hashlib.sha256(b"sample").digest(), "big")
k_attendu = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
assert rfc6979_k(x_p256, e, n_p256) == k_attendu
print("Test 1 réussi : vecteur de la RFC 6979 conforme")

# Test 2 : déterminisme (mêmes entrées, même nonce)
d, Q = keygen()
e1 = hacher_message("message A")
assert rfc6979_k(d, e1, n) == rfc6979_k(d, e1, n)
print("Test 2 réussi : nonce déterministe")

# Test 3 : messages différents, nonces différents
e2 = hacher_message("message B")
assert rfc6979_k(d, e1, n) != rfc6979_k(d, e2, n)
print("Test 3 réussi : nonces différents pour des messages différents")

# Test 4 : clés différentes, nonces différents
d2, Q2 = keygen()
assert rfc6979_k(d, e1, n) != rfc6979_k(d2, e1, n)
print("Test 4 réussi : nonces différents pour des clés différentes")

# Test 5 : k appartient toujours à [1, n-1]
for i in range(20):
    dd, QQ = keygen()
    k = rfc6979_k(dd, hacher_message("m" + str(i)), n)
    assert 1 <= k < n
print("Test 5 réussi : k dans [1, n-1]")

# Test 6 : signature déterministe et valide
msg = "Alice envoie 5 pièces à Bob"
sig1 = sign(d, msg)
sig2 = sign(d, msg)
sig1 = sign(d, msg)
sig2 = sign(d, msg)
print("signatures identiques :", sig1 == sig2)
print("signature valide      :", verify(Q, msg, sig1))
assert sig1 == sig2 and verify(Q, msg, sig1)
print("Test 6 réussi : signature déterministe et valide")