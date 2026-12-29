import ast
import hashlib
import inspect
import os
import random
import statistics

import pytest

from ed25519 import key_generation as kg
from ed25519.key_generation import generate_keypair, generate_seed, clamp_scalar
from ed25519.parameters import L
from ed25519.encoding_decoding import decode_point
from ed25519.curvePoint_operation import is_in_prime_subgroup, is_small_order

N = 2000


@pytest.fixture(scope="module")
def seeds():
    return [generate_seed() for _ in range(N)]


def hamming(a, b):
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def scalar_from_seed(seed):
    return int.from_bytes(clamp_scalar(hashlib.sha512(seed).digest()[:32]), "little")


# ----------------------------------------------------------- qualité de l'aléa
def test_seeds_are_unique(seeds):
    assert len(set(seeds)) == N                 # une collision de 256 bits = bug certain


def test_seeds_are_not_degenerate(seeds):
    for s in seeds[:500]:
        assert isinstance(s, bytes) and len(s) == 32
        assert s != bytes(32) and len(set(s)) > 1


def test_every_bit_position_is_balanced(seeds):
    """Détecte un bit bloqué à 0 ou 1 (octet oublié, masque erroné...)."""
    counts = [0] * 256
    for s in seeds:
        v = int.from_bytes(s, "big")
        for i in range(256):
            counts[i] += (v >> i) & 1
    # Binomiale(2000, 1/2) : écart-type ~22,4 ; tolérance 130 = 5,8 écarts-types
    for i, c in enumerate(counts):
        assert abs(c - N / 2) < 130, f"bit {i} déséquilibré : {c}/{N}"


def test_byte_values_are_uniform_chi_square(seeds):
    counts = [0] * 256
    for s in seeds:
        for byte in s:
            counts[byte] += 1
    expected = N * 32 / 256
    chi2 = sum((c - expected) ** 2 / expected for c in counts)
    assert 150 < chi2 < 400                      # attendu ~255 (255 degrés de liberté)


def test_independent_seeds_differ_in_about_half_their_bits(seeds):
    dists = [hamming(seeds[i], seeds[i + 1]) for i in range(300)]
    assert 122 < statistics.mean(dists) < 134    # attendu 128


def test_seed_source_is_secrets_not_random():
    tree = ast.parse(inspect.getsource(kg))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert "secrets" in imported
    assert not imported & {"random", "numpy"}    # Mersenne Twister : prédictible


def test_seed_does_not_depend_on_python_random_state():
    # Si generate_seed utilisait `random`, fixer sa graine donnerait la même seed.
    random.seed(1234)
    s1 = generate_seed()
    random.seed(1234)
    s2 = generate_seed()
    assert s1 != s2


# ------------------------------------------------------- génération de la paire
def test_each_keypair_consumes_a_fresh_seed(monkeypatch):
    produced = []

    def fake_seed():
        s = hashlib.sha256(len(produced).to_bytes(4, "big")).digest()
        produced.append(s)
        return s

    monkeypatch.setattr("ed25519.key_generation.generate_seed", fake_seed)
    pairs = [generate_keypair() for _ in range(4)]
    assert len(produced) == 4                    # un appel à generate_seed par paire
    assert [p[0] for p in pairs] == produced
    assert len({p[1] for p in pairs}) == 4       # clés publiques toutes différentes


def test_many_public_keys_are_valid_unique_and_safe():
    pks = set()
    for _ in range(12):
        seed, pk = generate_keypair()
        A = decode_point(pk)
        assert A is not None
        assert is_in_prime_subgroup(A) and not is_small_order(A)
        assert int.from_bytes(pk, "little") & ((1 << 255) - 1) < 2 ** 255 - 19   # y canonique
        pks.add(pk)
    assert len(pks) == 12


def test_keypair_leaks_nothing(capsys):
    seed, pk = generate_keypair()
    h = hashlib.sha512(seed).digest()
    assert seed not in pk and h[:32] not in pk and h[32:] not in pk
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""       # aucun print du secret


def test_avalanche_from_seed_to_public_key(monkeypatch):
    # Changer 1 bit de la seed doit changer ~la moitié des bits de la clé publique.
    diffs = []
    for _ in range(5):
        seed = bytearray(os.urandom(32))
        monkeypatch.setattr("ed25519.key_generation.generate_seed", lambda s=bytes(seed): s)
        _, pk1 = generate_keypair()
        seed[0] ^= 1
        monkeypatch.setattr("ed25519.key_generation.generate_seed", lambda s=bytes(seed): s)
        _, pk2 = generate_keypair()
        diffs.append(hamming(pk1, pk2))
    assert 90 < statistics.mean(diffs) < 166     # attendu ~128


# ----------------------------------------------------------------- le « clamp »
def test_clamp_only_touches_expected_bits():
    mask = 0b111 | (1 << 254) | (1 << 255)
    for _ in range(300):
        h = os.urandom(32)
        before = int.from_bytes(h, "little")
        c = clamp_scalar(h)
        after = int.from_bytes(c, "little")
        assert (before ^ after) & ~mask == 0     # tous les autres bits sont intacts
        assert after & mask == 1 << 254          # bits 0-2 et 255 à 0, bit 254 à 1
        assert clamp_scalar(c) == c              # idempotent


def test_clamped_private_scalar_is_never_zero_mod_L(seeds):
    """Preuve : a est multiple de 8 et dans [2^254, 2^255). Si a était multiple de L
    (L impair), a serait multiple de 8L. Or 8L > 2^255 > a > 0 : impossible.
    Donc A = a·B n'est jamais le neutre, quelle que soit la seed."""
    assert 8 * L > 2 ** 255
    for s in seeds[:1000]:
        a = scalar_from_seed(s)
        assert a % 8 == 0 and 2 ** 254 <= a < 2 ** 255
        assert a % L != 0


@pytest.mark.parametrize("bad", [None, 123, "x" * 32, [0] * 32, 1.5])
def test_clamp_rejects_wrong_types(bad):
    with pytest.raises(TypeError):
        clamp_scalar(bad)


@pytest.mark.parametrize("n", [0, 1, 31, 33, 64])
def test_clamp_rejects_wrong_lengths_without_echoing_the_input(n):
    data = os.urandom(n)
    with pytest.raises(ValueError) as exc:
        clamp_scalar(data)
    msg = str(exc.value)
    assert (data.hex() not in msg or n == 0) and repr(data) not in msg


# --------------------------------------------- seeds extrêmes vs une référence
@pytest.mark.parametrize("seed", [bytes(32), b"\xff" * 32, bytes(31) + b"\x01", bytes(range(32))],
    ids=["zeros", "ones", "one", "range"])
def test_edge_seeds_match_openssl(monkeypatch, seed):
    ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    monkeypatch.setattr("ed25519.key_generation.generate_seed", lambda: seed)
    returned_seed, pk = generate_keypair()
    ref = ed.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    assert returned_seed == seed and pk == ref
