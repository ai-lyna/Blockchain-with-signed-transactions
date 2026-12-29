import hashlib
import os

import pytest

from ed25519 import signing
from ed25519.signing import sign_message
from ed25519.verification import verify
from ed25519.key_generation import generate_keypair, clamp_scalar
from ed25519.encoding_decoding import decode_point, encode_point
from ed25519.curvePoint_operation import is_in_prime_subgroup, point_scalar_mult
from ed25519.parameters import L, POINT_BASE, NEUTRE

ed_ref = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")


def reference(seed):
    key = ed_ref.Ed25519PrivateKey.from_private_bytes(seed)
    return key, key.public_key().public_bytes_raw()


# -------------------------------------------- cas limites : taille des messages
# 47/48 et 79/80 : frontières de bloc de SHA-512 pour H(R||A||M) et H(prefix||M)
@pytest.mark.parametrize("n", [0, 1, 47, 48, 49, 79, 80, 81, 127, 128, 129, 255, 256, 1000, 65536])
def test_message_lengths_match_openssl(n):
    seed = os.urandom(32)
    key, pk = reference(seed)
    msg = os.urandom(n)
    assert sign_message(seed, pk, msg) == key.sign(msg)


def test_special_messages_match_openssl():
    seed = os.urandom(32)
    key, pk = reference(seed)
    h = hashlib.sha512(seed).digest()
    for msg in (b"\x00" * 1000, b"\xff" * 1000, pk, seed, h, h[:32], h[32:]):
        assert sign_message(seed, pk, msg) == key.sign(msg)


@pytest.mark.parametrize("seed", [bytes(32), b"\xff" * 32, bytes(31) + b"\x01", bytes(range(32))],
    ids=["zeros", "ones", "one", "range"])
def test_edge_seeds_match_openssl(seed):
    key, pk = reference(seed)
    for msg in (b"", b"edge seed"):
        assert sign_message(seed, pk, msg) == key.sign(msg)


def test_random_keys_and_messages_match_openssl():
    for _ in range(8):
        seed, msg = os.urandom(32), os.urandom(os.urandom(1)[0])
        key, pk = reference(seed)
        assert sign_message(seed, pk, msg) == key.sign(msg)


def test_edge_messages_roundtrip_with_verify():
    seed, pk = generate_keypair()
    for n in (0, 1, 127, 128, 129, 1000):
        msg = os.urandom(n)
        assert verify(pk, msg, sign_message(seed, pk, msg)) is True


# ------------------------------------------------------- forme de la signature
def test_signatures_are_well_formed_over_many_keys():
    for _ in range(12):
        seed, pk = generate_keypair()
        sig = sign_message(seed, pk, os.urandom(20))
        assert isinstance(sig, bytes) and len(sig) == 64
        S = int.from_bytes(sig[32:], "little")
        assert 0 <= S < L                        # S canonique (sinon signature malléable)
        assert sig[63] < 0x20                    # donc les 3 bits de poids fort de S sont à 0
        R = decode_point(sig[:32])
        assert R is not None and R != NEUTRE and is_in_prime_subgroup(R)


# --------------------------------------------------------------------- nonce
def test_nonce_is_distinct_for_close_messages():
    seed, pk = generate_keypair()
    msgs = [b"", b"\x00", b"m", b"M", b"m\x00", b"m\x00\x00"] + [os.urandom(16) for _ in range(20)]
    nonces = {sign_message(seed, pk, m)[:32] for m in msgs}    # R = r·B, r = nonce
    assert len(nonces) == len(msgs)              # nonce réutilisée => clé privée récupérable


def test_nonce_differs_across_keys_for_the_same_message():
    msg = b"same message"
    nonces = set()
    for _ in range(6):
        seed, pk = generate_keypair()
        nonces.add(sign_message(seed, pk, msg)[:32])
    assert len(nonces) == 6                      # la nonce dépend du secret `prefix`


def test_signing_is_pure_no_hidden_state():
    s1, pk1 = generate_keypair()
    s2, pk2 = generate_keypair()
    a1 = sign_message(s1, pk1, b"A")
    b1 = sign_message(s2, pk2, b"A")
    assert sign_message(s1, pk1, b"A") == a1     # signer d'autres choses entre-temps ne change rien
    assert sign_message(s2, pk2, b"A") == b1 and a1 != b1


def test_DEMO_nonce_reuse_reveals_private_key():
    """Démonstration (pour le rapport) de POURQUOI la nonce doit être unique.
    On fabrique à la main deux signatures VALIDES avec la même nonce r :
        S1 = r + k1·a ,  S2 = r + k2·a   =>   a = (S1 - S2) / (k1 - k2)  mod L
    """
    seed, pk = generate_keypair()
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(clamp_scalar(h[:32]), "little")
    r = int.from_bytes(hashlib.sha512(h[32:] + b"n'importe quoi").digest(), "little") % L
    R_enc = encode_point(point_scalar_mult(r, POINT_BASE))

    def sign_with_fixed_r(msg):
        k = int.from_bytes(hashlib.sha512(R_enc + pk + msg).digest(), "little") % L
        return k, R_enc + ((r + k * a) % L).to_bytes(32, "little")

    k1, sig1 = sign_with_fixed_r(b"payer Bob 1")
    k2, sig2 = sign_with_fixed_r(b"payer Bob 1000")
    assert verify(pk, b"payer Bob 1", sig1) and verify(pk, b"payer Bob 1000", sig2)

    S1, S2 = int.from_bytes(sig1[32:], "little"), int.from_bytes(sig2[32:], "little")
    recovered = ((S1 - S2) * pow(k1 - k2, -1, L)) % L
    assert recovered == a % L                    # la clé privée est retrouvée
    assert point_scalar_mult(recovered, POINT_BASE) == decode_point(pk)


# -------------------------------------------------------- validation des entrées
@pytest.mark.parametrize("bad", [None, 123, "a" * 32, [0] * 32, 3.5, b"", b"\x00" * 31, b"\x00" * 33, b"\x00" * 64])
def test_bad_seed_rejected(bad):
    _, pk = generate_keypair()
    with pytest.raises((TypeError, ValueError)):
        sign_message(bad, pk, b"m")


@pytest.mark.parametrize("bad", [None, 123, "a" * 32, [0] * 32, 3.5, b"", b"\x00" * 31, b"\x00" * 33, b"\x00" * 64])
def test_bad_public_key_rejected(bad):
    seed, _ = generate_keypair()
    with pytest.raises((TypeError, ValueError)):
        sign_message(seed, bad, b"m")


@pytest.mark.parametrize("bad", ["texte", None, 123, [1, 2], 3.5])
def test_bad_message_type_rejected(bad):
    seed, pk = generate_keypair()
    with pytest.raises(TypeError):
        sign_message(seed, pk, bad)


def test_bytearray_message_is_either_rejected_or_signed_identically():
    # Quelle que soit ta politique (accepter ou refuser), jamais de signature différente.
    seed, pk = generate_keypair()
    try:
        sig = sign_message(seed, pk, bytearray(b"msg"))
    except TypeError:
        return
    assert sig == sign_message(seed, pk, b"msg")


def test_bytearray_keys_give_same_signature_and_are_not_mutated():
    seed, pk = generate_keypair()
    seed_ba, pk_ba = bytearray(seed), bytearray(pk)
    assert sign_message(seed_ba, pk_ba, b"m") == sign_message(seed, pk, b"m")
    assert bytes(seed_ba) == seed and bytes(pk_ba) == pk


# ------------------------------------------------------- pas de fuite du secret
def test_errors_do_not_echo_the_secret():
    _, pk = generate_keypair()
    short_seed = os.urandom(16)
    with pytest.raises((TypeError, ValueError)) as exc:
        sign_message(short_seed, pk, b"m")
    text = str(exc.value)
    assert short_seed.hex() not in text and repr(short_seed) not in text


def test_signing_prints_nothing(capsys):
    seed, pk = generate_keypair()
    sign_message(seed, pk, b"m")
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""


def test_module_holds_no_global_secret():
    # Une clé générée au niveau du module (seed = ... à l'import) serait un secret
    # partagé par tous les appels, et ralentirait chaque import.
    leaks = [n for n, v in vars(signing).items()
            if not n.startswith("__") and isinstance(v, (bytes, bytearray)) and len(v) == 32]
    assert leaks == []


# ------------------------------------------------- amélioration de conception

def test_mismatched_public_key_is_rejected():
    """Aujourd'hui une clé publique incohérente donne SANS ERREUR une signature
    invalide (la clé publique entre dans k = H(R||A||M)). Correction : recalculer
    A = a·B dans sign_message et lever ValueError si encode_point(A) != public_key.
    Une fois corrigé, ce test réussira : supprime alors le décorateur xfail."""
    seed, _ = generate_keypair()
    _, other_pk = generate_keypair()
    with pytest.raises((ValueError, TypeError)):
        sign_message(seed, other_pk, b"msg")
