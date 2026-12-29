from ed25519.key_generation import generate_keypair, clamp_scalar, sha512, generate_seed
from ed25519.encoding_decoding import decode_point, encode_point
from ed25519.parameters import POINT_BASE, NEUTRE, L
from ed25519.curvePoint_operation import (
    point_scalar_mult, is_on_curve, is_small_order, is_in_prime_subgroup
)
import pytest
import hashlib
import os

def test_generate_seed():
    seed = generate_seed()
    assert isinstance(seed, bytes)
    assert len(seed) == 32

def test_sha512():
    data = b"test Ed25519"
    expected_hash = sha512(data)
    assert isinstance(expected_hash, bytes)
    assert len(expected_hash) == 64
    assert expected_hash == hashlib.sha512(data).digest()  # Consistency check
    # Test that different inputs produce different hashes
    data2 = b"test Ed25519 different"
    assert sha512(data) != sha512(data2)
    #test invalid input type
    with pytest.raises(TypeError):
        sha512("hola ed25519")  # Non-bytes input should raise TypeError   

def test_clamp_scalar():
    h0 = bytes([255] * 32)  # All bits set to 1
    result = clamp_scalar(h0)
    assert isinstance(result, bytes)
    assert len(result) == 32

    assert result[0] & 7 == 0  # First byte's last 3 bits should be 0
    assert result[31] & 128 == 0  # Last byte's most significant bit should be 0
    assert result[31] & 64 != 0  # Last byte's second most significant bit should be 1

    #test clamp scalar knwo result
    expected_result = bytes([248] + [255] * 30 + [127])  # Expected result after clamping
    assert result == expected_result

    #test
    with pytest.raises(TypeError):
        clamp_scalar("not bytes")  # Non-bytes input should raise TypeError
    with pytest.raises(TypeError):
        clamp_scalar(123)  # Input with wrong type should raise TypeError
    with pytest.raises(ValueError):
        clamp_scalar(b"\x01" * 16)

    with pytest.raises(ValueError):
        clamp_scalar(b"\x01" * 64)

def test_clamp_scalar_mathematical_properties():
    h0 = os.urandom(32)

    result = clamp_scalar(h0)
    a = int.from_bytes(result, "little")

    assert a % 8 == 0
    assert 2**254 <= a < 2**255
    
def test_generate_keypair():
    seed, public_key = generate_keypair()
    # Format : 2 valeurs de 32 octets chacune
    assert isinstance(seed, bytes)
    assert len(seed) == 32
    assert isinstance(public_key, bytes)
    assert len(public_key) == 32

    
    seed2, public_key2 = generate_keypair()
    # Deux paires de cles generees doivent etre differentes
    assert seed != seed2
    assert public_key != public_key2

def test_generate_keypair_is_valid_point():
    seed, public_key = generate_keypair()
    A = decode_point(public_key)
    assert A is not None  # The public key should decode to a valid point
    assert is_on_curve(A)  # The point should be on the curve
    assert not is_small_order(A)  # The point should not be of small order
    assert is_in_prime_subgroup(A)  # The point should be in the prime subgroup

def test_generate_keypair_matches_manual_computation(monkeypatch):
    # On impose une seed fixe pour recalculer la cle publique "à la main"
    seed = os.urandom(32)
    monkeypatch.setattr("ed25519.key_generation.generate_seed", lambda: seed)
    # On génère la paire de cles avec la seed imposee
    # On recupere la cle publique generee 
    returned_seed, public_key = generate_keypair()
    assert returned_seed == seed  # The returned seed should match the imposed seed

    h= hashlib.sha512(seed).digest()
    a = int.from_bytes(clamp_scalar(h[:32]), 'little')
    A = point_scalar_mult(a, POINT_BASE)

    assert public_key == encode_point(A)  #la cle publique generee doit etre egale au point A calcule "à la main"


@pytest.mark.parametrize("seed_hex, pk_hex", [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
])
def test_generate_keypair_rfc8032_vectors(monkeypatch, seed_hex, pk_hex):
    monkeypatch.setattr("ed25519.key_generation.generate_seed", lambda: bytes.fromhex(seed_hex))
    returned_seed, public_key = generate_keypair()
    assert returned_seed.hex() == seed_hex
    assert public_key.hex() == pk_hex

def test_generate_keypair_deterministic_for_same_seed(monkeypatch):
    seed = os.urandom(32)
    monkeypatch.setattr("ed25519.key_generation.generate_seed", lambda: seed)
    assert generate_keypair() == generate_keypair()

def test_generate_seed_uses_secure_random(monkeypatch):
    def fake_token_bytes(n):
        assert n == 32
        return b"\x01" * 32

    monkeypatch.setattr(
        "ed25519.key_generation.secrets.token_bytes",
        fake_token_bytes
    )

    assert generate_seed() == b"\x01" * 32