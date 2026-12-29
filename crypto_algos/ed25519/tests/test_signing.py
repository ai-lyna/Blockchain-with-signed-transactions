
import pytest
import os

from ed25519.signing import sign_message
from ed25519.key_generation import generate_keypair
from ed25519.encoding_decoding import decode_point
from ed25519.parameters import L
from ed25519.curvePoint_operation import is_on_curve

def test_signature_format():
    seed, public_key = generate_keypair()
    message = b"Test message for signature"
    signature = sign_message(seed, public_key, message)

    assert isinstance(signature, bytes)
    assert len(signature) == 64  # Signature should be 64 bytes long

def test_signature_deterministic():
    seed , public_key = generate_keypair()
    message = b"Deterministic signature test"
    signature1 = sign_message(seed, public_key, message)
    signature2 = sign_message(seed, public_key, message)

    assert signature1 == signature2  # Signatures should be identical for the same input

# 3. Deux messages differents doivent produire des signatures differentes
def test_signature_different_messages():
    seed , public_key = generate_keypair()
    message1 = b"Message one"
    message2 = b"Message two"
    signature1 = sign_message(seed, public_key, message1)
    signature2 = sign_message(seed, public_key, message2)

    assert signature1 != signature2  # Signatures should differ for different messages
def test_signature_empty_message():
    seed , public_key = generate_keypair()
    message = b""
    signature = sign_message(seed, public_key, message)

    assert isinstance(signature, bytes)
    assert len(signature) == 64  # Signature should be 64 bytes long

def test_long_message():
    seed, public_key = generate_keypair()
    message = os.urandom(10000)

    signature = sign_message(seed, public_key, message)

    assert isinstance(signature, bytes)
    assert len(signature) == 64

def test_signature_components():
    seed, public_key = generate_keypair()
    message = b"Test structure"

    signature = sign_message(seed, public_key, message)

    R_encoded = signature[:32]
    S_encoded = signature[32:]

    R = decode_point(R_encoded)
    S = int.from_bytes(S_encoded, "little")

    assert R is not None
    assert is_on_curve(R)
    assert 0 <= S < L  # S should be in the range [0, L)

def test_invalid_seed_type():
    _, public_key = generate_keypair()
    with pytest.raises(TypeError):
        sign_message("not bytes", public_key, b"message")  # Non-bytes seed should raise TypeError
def test_invalid_public_key_type():
    seed, _ = generate_keypair()
    with pytest.raises(TypeError):
        sign_message(seed, "not bytes", b"message")  # Non-bytes public key should raise TypeError

def test_invalid_message_type():
    seed, public_key = generate_keypair()

    with pytest.raises(TypeError):
        sign_message(seed, public_key, "message")

def test_invalid_seed_length():
    _, public_key = generate_keypair()

    with pytest.raises(TypeError):
        sign_message(b"\x01" * 16, public_key, b"message")


def test_invalid_public_key_length():
    seed, _ = generate_keypair()

    with pytest.raises(TypeError):
        sign_message(seed, b"\x01" * 16, b"message")

def test_bytearray_inputs():
    seed, public_key = generate_keypair()
    message = b"Test bytearray"

    signature = sign_message(
        bytearray(seed),
        bytearray(public_key),
        message
    )

    assert isinstance(signature, bytes)
    assert len(signature) == 64

@pytest.mark.parametrize("seed_hex, pk_hex, message, expected_signature", [
    (
        "9d61b19deffd5a60ba844af492ec2cc4"
        "4449c5697b326919703bac031cae7f60",

        "d75a980182b10ab7d54bfed3c964073a"
        "0ee172f3daa62325af021a68f707511a",

        b"",

        "e5564300c360ac729086e2cc806e828a"
        "84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46b"
        "d25bf5f0595bbe24655141438e7a100b"
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f"
        "5b8a319f35aba624da8cf6ed4fb8a6fb",

        "3d4017c3e843895a92b70aa74d1b7ebc"
        "9c982ccf2ec4968cc0cd55f12af4660c",

        bytes.fromhex("72"),

        "92a009a9f0d4cab8720e820b5f642540"
        "a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c"
        "387b2eaeb4302aeeb00d291612bb0c00"
    )
])
def test_sign_message_rfc8032(seed_hex, pk_hex, message, expected_signature):

    seed = bytes.fromhex(seed_hex)
    public_key = bytes.fromhex(pk_hex)
    signature = sign_message(seed, public_key, message)
    assert signature.hex() == expected_signature

