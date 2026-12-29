import hashlib
import os
import pytest

from ed25519.verification import verify
from ed25519.signing import sign_message
from ed25519.key_generation import generate_keypair, clamp_scalar
from ed25519.parameters import L, P, NEUTRE, POINT_BASE
from ed25519.encoding_decoding import encode_point, decode_point
from ed25519.curvePoint_operation import point_scalar_mult, point_add
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
def sha512(b):
    return hashlib.sha512(b).digest()

def private_scalar(seed):
    return int.from_bytes(clamp_scalar(sha512(seed)[:32]), "little")

def nonce(seed, msg):
    return int.from_bytes(sha512(sha512(seed)[32:] + msg), "little") % L

def challenge(R_enc, pk, msg):
    return int.from_bytes(sha512(R_enc + pk + msg), "little") % L

def make_signature(a, r, R_point, pk, msg):
    R_enc = encode_point(R_point)
    S = (r + challenge(R_enc, pk, msg) * a) % L
    return R_enc + S.to_bytes(32, "little")

@pytest.fixture(scope="module")
def torsion_points():
    found = set()
    y = 2
    while len(found) < 8 and y < 2000:
        pt = decode_point(y.to_bytes(32, "little"))
        if pt is not None:
            found.add(point_scalar_mult(L, pt))
        y += 1
    assert len(found) == 8
    return list(found)

def test_valid_signature():
    seed, public_key = generate_keypair()
    message = b"Hello Ed25519"

    signature = sign_message(seed, public_key, message)

    assert verify(public_key, message, signature) is True
# test signature invalide avec un message modifie
def test_modified_message():
    seed, public_key = generate_keypair()

    message = b"Transfer 100 DA"
    signature = sign_message(seed, public_key, message)

    modified_message = b"Transfer 1000 DA"

    assert verify(public_key, modified_message, signature) is False
# Tester une signature modifee
def test_modified_signature():
    seed, public_key = generate_keypair()
    message = b"Hello"

    signature = sign_message(seed, public_key, message)

    modified_signature = bytearray(signature)
    modified_signature[0] ^= 1 # ^= 1 inverse le bit de poids faible du premier octet.

    assert verify(public_key, message, modified_signature) is False

# Tester une valeur S invalide
def test_invalid_S():
    seed, public_key = generate_keypair()
    message = b"Hello"

    signature = sign_message(seed, public_key, message)

    invalid_signature = signature[:32] + L.to_bytes(32, "little")

    assert verify(public_key, message, invalid_signature) is False

#Tester une cle publique de petit ordre

def test_reject_neutral_public_key():
    neutral_encoded = encode_point(NEUTRE)

    signature = neutral_encoded + (0).to_bytes(32, "little")

    assert verify(neutral_encoded, b"message", signature) is False

#test cle publique modier 
def test_modified_public_key():
    seed, public_key = generate_keypair()
    _, public_key2 = generate_keypair()

    message = b"Hello Ed25519"

    signature = sign_message(seed, public_key, message)
    assert verify(public_key2, message, signature) is False
#test signature trop courte
def test_signature_too_short():
    seed, public_key = generate_keypair()
    message = b"Hello"

    signature = sign_message(seed, public_key, message)
    short_signature = signature[:63]

    assert verify(public_key, message, short_signature) is False
#test signature avec R egale a l'element neutre
def test_reject_neutral_R():
    seed, public_key = generate_keypair()
    message = b"Hello"

    signature = sign_message(seed, public_key, message)

    neutral_encoded = encode_point(NEUTRE)

    invalid_signature = neutral_encoded + signature[32:]

    assert verify(public_key, message, invalid_signature) is False
#test signature avec S plus grand que L
def test_S_greater_than_L():
    seed, public_key = generate_keypair()
    message = b"Hello"

    signature = sign_message(seed, public_key, message)

    invalid_S = (L + 1).to_bytes(32, "little")
    invalid_signature = signature[:32] + invalid_S

    assert verify(public_key, message, invalid_signature) is False

def test_helper_reproduces_real_signature():
    # Si cet outil fabrique exactement la vraie signature, alors les signatures
    # "truquées" plus bas ne sont invalides QUE à cause de ce qu'on a modifié.
    seed, pk = generate_keypair()
    msg = b"calibration"
    r, a = nonce(seed, msg), private_scalar(seed)
    R = point_scalar_mult(r, POINT_BASE)
    assert make_signature(a, r, R, pk, msg) == sign_message(seed, pk, msg)

@pytest.mark.parametrize("pk,msg,sig", [
    ("str", b"m", b"\x00" * 64), (None, b"m", b"\x00" * 64),
    (b"\x00" * 32, "str", b"\x00" * 64), (b"\x00" * 32, b"m", "str"),
])
def test_wrong_types_raise(pk, msg, sig):
    with pytest.raises(TypeError):
        verify(pk, msg, sig)

@pytest.mark.parametrize("pk_len,sig_len", [(0, 64), (31, 64), (33, 64), (32, 0), (32, 63), (32, 65)])
def test_wrong_lengths_return_false(pk_len, sig_len):
    assert verify(b"\x01" * pk_len, b"m", b"\x01" * sig_len) is False

def test_accepts_bytearray():
    seed, pk = generate_keypair()
    sig = sign_message(seed, pk, b"m")
    assert verify(bytearray(pk), bytearray(b"m"), bytearray(sig)) is True

@pytest.mark.parametrize("pos,mask", [
    (0, 0x01), (15, 0x10), (30, 0x01),
    (31, 0x80),                  # bit de signe de x pour R : donne -R
    (32, 0x01), (48, 0x08), (62, 0x01),
    (63, 0x80),                  # S >= 2^255, donc S >= L
])
def test_bit_flip_in_signature(pos, mask):
    seed, pk = generate_keypair()
    sig = bytearray(sign_message(seed, pk, b"integrity"))
    sig[pos] ^= mask
    assert verify(pk, b"integrity", bytes(sig)) is False

def test_bit_flip_in_public_key_and_message():
    seed, pk = generate_keypair()
    sig = sign_message(seed, pk, b"integrity")
    bad_pk = bytearray(pk); bad_pk[5] ^= 1
    assert verify(bytes(bad_pk), b"integrity", sig) is False
    assert verify(pk, b"integrity ", sig) is False       # un octet de plus
    assert verify(pk, b"Integrity", sig) is False        # une lettre change

def test_signature_not_valid_for_other_message_or_key():
    seed1, pk1 = generate_keypair()
    _, pk2 = generate_keypair()
    sig = sign_message(seed1, pk1, b"A")
    assert verify(pk1, b"A", sig) is True
    assert verify(pk1, b"B", sig) is False
    assert verify(pk2, b"A", sig) is False
def test_malleability_S_plus_L():
    seed, pk = generate_keypair()
    msg = b"malleable?"
    sig = sign_message(seed, pk, msg)
    S = int.from_bytes(sig[32:], "little")
    forged = sig[:32] + (S + L).to_bytes(32, "little")     # même équation mathématique
    assert verify(pk, msg, sig) is True
    assert verify(pk, msg, forged) is False                # seul `S < L` la rejette

def test_S_max_value():
    seed, pk = generate_keypair()
    sig = sign_message(seed, pk, b"m")
    assert verify(pk, b"m", sig[:32] + b"\xff" * 32) is False

def test_non_canonical_and_invalid_encodings():
    seed, pk = generate_keypair()
    msg = b"m"
    sig = sign_message(seed, pk, msg)

    nc = (P + 1).to_bytes(32, "little")                    # y = p+1 est y = 1 déguisé
    assert verify(nc, msg, sig) is False
    assert verify(pk, msg, nc + sig[32:]) is False

    minus_zero = (1 | (1 << 255)).to_bytes(32, "little")   # x = 0 avec bit de signe 1
    assert verify(minus_zero, msg, sig) is False
    assert verify(pk, msg, minus_zero + sig[32:]) is False

    y = 2                                                  # un y qui n'est sur aucun point
    while decode_point(y.to_bytes(32, "little")) is not None:
        y += 1
    not_on_curve = y.to_bytes(32, "little")
    assert verify(not_on_curve, msg, sig) is False
    assert verify(pk, msg, not_on_curve + sig[32:]) is False

def test_random_garbage_never_crashes_never_validates():
    for _ in range(20):
        assert verify(os.urandom(32), b"m", os.urandom(64)) is False

def test_small_order_public_key_universal_forgery(torsion_points):
    S = 123456789
    R = point_scalar_mult(S, POINT_BASE)
    sig = encode_point(R) + S.to_bytes(32, "little")
    for T in torsion_points:                    # les 8 points, neutre compris
        pk = encode_point(T)
        assert verify(pk, b"n'importe quel message", sig) is False
        assert verify(pk, b"un autre message", sig) is False

def test_small_order_R_rejected(torsion_points):
    # Avec S = k·a, l'équation cofactorisée est vraie pour tout R de petit ordre
    seed, pk = generate_keypair()
    a, msg = private_scalar(seed), b"small R"
    for T in torsion_points:
        R_enc = encode_point(T)
        S = (challenge(R_enc, pk, msg) * a) % L
        assert verify(pk, msg, R_enc + S.to_bytes(32, "little")) is False

def test_mixed_order_R_rejected(torsion_points):
    seed, pk = generate_keypair()
    a, msg = private_scalar(seed), b"mixed R"
    r = nonce(seed, msg)
    T = next(t for t in torsion_points if t != NEUTRE)
    R = point_add(point_scalar_mult(r, POINT_BASE), T)
    assert verify(pk, msg, make_signature(a, r, R, pk, msg)) is False

def test_mixed_order_public_key_rejected(torsion_points):
    seed, pk = generate_keypair()
    a, msg = private_scalar(seed), b"mixed A"
    T = next(t for t in torsion_points if t != NEUTRE)
    pk2 = encode_point(point_add(decode_point(pk), T))     # A' = A + T
    r = nonce(seed, msg)
    R = point_scalar_mult(r, POINT_BASE)
    assert verify(pk2, msg, make_signature(a, r, R, pk2, msg)) is False

def test_interop_with_openssl_both_directions():
    
    for _ in range(3):                                     # OpenSSL signe, nous vérifions
        key = Ed25519PrivateKey.generate()
        pk, msg = key.public_key().public_bytes_raw(), os.urandom(40)
        assert verify(pk, msg, key.sign(msg)) is True
    seed, pk = generate_keypair()                          # nous signons, OpenSSL vérifie
    sig = sign_message(seed, pk, b"msg")
    Ed25519PublicKey.from_public_bytes(pk).verify(sig, b"msg")   # lève une exception si invalide

RFC_VECTORS = [
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "",
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "72",
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
]

@pytest.mark.parametrize("pk_hex,msg_hex,sig_hex", RFC_VECTORS)
def test_rfc8032_vectors_verify(pk_hex, msg_hex, sig_hex):
    pk, msg, sig = bytes.fromhex(pk_hex), bytes.fromhex(msg_hex), bytes.fromhex(sig_hex)
    assert verify(pk, msg, sig) is True
    bad = bytearray(sig); bad[10] ^= 1
    assert verify(pk, msg, bytes(bad)) is False
    assert verify(pk, msg + b"x", sig) is False