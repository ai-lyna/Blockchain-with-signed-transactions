"""
Tests EdDSA (Ed25519) : implémentation from scratch vs bibliothèque 'cryptography'.

Lancer depuis la racine du projet :
    python -m pytest ed25519/tests/test_edDSA.py -v -s
(-v : détail de chaque test, -s : afficher les print, utile pour les temps)
"""
import time
import pytest

# Bibliothèque de référence (wrapper autour de 'cryptography')
from ed25519 import eddsa_lib as lib

# Ton code from scratch
from ed25519 import key_generation, signing, verification
from ed25519.curvePoint_operation import point_scalar_mult
from ed25519.parameters import POINT_BASE, L
from ed25519.encoding_decoding import encode_point


# =====================================================================
# Données de test : vecteurs officiels de la RFC 8032 (section 7.1)
# Chaque vecteur = (seed, clé publique attendue, message, signature attendue)
# Ce sont des valeurs publiées : si ton code les reproduit, il est correct.
# =====================================================================
RFC_VECTORS = [
    # TEST 1 : message vide
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
        "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    # TEST 2 : message d'un octet (0x72)
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
]
# Vérifie les valeurs ci-dessus avec la RFC 8032 si un test échoue sur les deux
# implémentations à la fois (cela voudrait dire une faute de recopie).

MESSAGES = [b"", b"hola", b"Transaction blockchain", b"A" * 1000]


# =====================================================================
# 1. VECTEURS OFFICIELS RFC 8032
# Objectif : prouver que chaque implémentation est conforme à la norme.
# =====================================================================
@pytest.mark.parametrize("seed_hex, pub_hex, msg_hex, sig_hex", RFC_VECTORS)
def test_rfc8032_bibliotheque(seed_hex, pub_hex, msg_hex, sig_hex):
    """La bibliothèque reproduit les vecteurs officiels (sanity check)."""
    seed, pub = bytes.fromhex(seed_hex), bytes.fromhex(pub_hex)
    msg, sig = bytes.fromhex(msg_hex), bytes.fromhex(sig_hex)
    assert lib.public_from_seed(seed) == pub
    assert lib.sign(seed, msg) == sig
    assert lib.verify(pub, msg, sig)


@pytest.mark.parametrize("seed_hex, pub_hex, msg_hex, sig_hex", RFC_VECTORS)
def test_rfc8032_cle_publique_scratch(seed_hex, pub_hex, msg_hex, sig_hex):
    """
    Teste UNIQUEMENT la génération de clé publique de ton code :
    SHA-512(seed) -> clamp -> a -> A = a*B -> encode_point(A).
    Si ça échoue : problème dans clamp_scalar, point_scalar_mult ou encode_point.
    """
    seed, pub = bytes.fromhex(seed_hex), bytes.fromhex(pub_hex)
    h = key_generation.sha512(seed)
    a = int.from_bytes(key_generation.clamp_scalar(h[:32]), "little")
    A = point_scalar_mult(a, POINT_BASE)
    assert encode_point(A) == pub


@pytest.mark.parametrize("seed_hex, pub_hex, msg_hex, sig_hex", RFC_VECTORS)
def test_rfc8032_signature_scratch(seed_hex, pub_hex, msg_hex, sig_hex):
    """
    Teste la signature de ton code. Si la clé publique passe mais pas ici :
    problème dans le calcul de r, R, k ou S.
    """
    seed, pub = bytes.fromhex(seed_hex), bytes.fromhex(pub_hex)
    msg, sig = bytes.fromhex(msg_hex), bytes.fromhex(sig_hex)
    assert signing.sign_message(seed, pub, msg) == sig


@pytest.mark.parametrize("seed_hex, pub_hex, msg_hex, sig_hex", RFC_VECTORS)
def test_rfc8032_verification_scratch(seed_hex, pub_hex, msg_hex, sig_hex):
    """Ton verify accepte les signatures officielles."""
    pub = bytes.fromhex(pub_hex)
    msg, sig = bytes.fromhex(msg_hex), bytes.fromhex(sig_hex)
    assert verification.verify(pub, msg, sig) is True


# =====================================================================
# 2. GÉNÉRATION DE CLÉS (ton code)
# =====================================================================
def test_keygen_format():
    """Seed et clé publique font 32 octets, et deux appels donnent des clés différentes."""
    seed1, pub1 = key_generation.generate_keypair()
    seed2, pub2 = key_generation.generate_keypair()
    assert len(seed1) == 32 and len(pub1) == 32
    assert seed1 != seed2 and pub1 != pub2  # aléa cryptographique


def test_keygen_scratch_vs_lib():
    """
    La bibliothèque, à partir de TA seed, dérive la même clé publique que ton code.
    On répète 10 fois car la seed est aléatoire.
    """
    for _ in range(10):
        seed, pub = key_generation.generate_keypair()
        assert lib.public_from_seed(seed) == pub


def test_clamp_scalar():
    """Vérifie les 3 règles du clamp : bits 0-2 à 0, bit 255 à 0, bit 254 à 1."""
    for _ in range(20):
        h0 = key_generation.generate_seed()  # 32 octets aléatoires
        c = key_generation.clamp_scalar(h0)
        assert c[0] & 0b111 == 0          # 3 bits de poids faible à 0 (multiple de 8)
        assert c[31] & 0b10000000 == 0    # bit le plus significatif à 0
        assert c[31] & 0b01000000 != 0    # deuxième bit le plus significatif à 1
        assert c[1:31] == h0[1:31]        # les octets du milieu ne changent pas


def test_clamp_scalar_entrees_invalides():
    with pytest.raises(TypeError):
        key_generation.clamp_scalar("pas des octets")
    with pytest.raises(ValueError):
        key_generation.clamp_scalar(b"\x00" * 31)


# =====================================================================
# 3. SIGNATURE : comparaison scratch vs bibliothèque
# EdDSA est DÉTERMINISTE : même seed + même message = même signature.
# =====================================================================
@pytest.mark.parametrize("msg", MESSAGES)
def test_signature_identique_scratch_vs_lib(msg):
    seed, pub = key_generation.generate_keypair()
    sig_scratch = signing.sign_message(seed, pub, msg)
    sig_lib = lib.sign(seed, msg)
    assert len(sig_scratch) == 64
    assert sig_scratch == sig_lib


def test_signature_deterministe():
    seed, pub = key_generation.generate_keypair()
    assert signing.sign_message(seed, pub, b"abc") == signing.sign_message(seed, pub, b"abc")


def test_signature_messages_differents():
    seed, pub = key_generation.generate_keypair()
    assert signing.sign_message(seed, pub, b"a") != signing.sign_message(seed, pub, b"b")


def test_sign_cle_publique_incorrecte():
    """sign_message doit refuser une clé publique qui ne correspond pas à la seed."""
    seed, _ = key_generation.generate_keypair()
    _, autre_pub = key_generation.generate_keypair()
    with pytest.raises(ValueError):
        signing.sign_message(seed, autre_pub, b"msg")


def test_sign_types_invalides():
    seed, pub = key_generation.generate_keypair()
    with pytest.raises(TypeError):
        signing.sign_message(b"trop court", pub, b"msg")
    with pytest.raises(TypeError):
        signing.sign_message(seed, b"trop court", b"msg")
    with pytest.raises(TypeError):
        signing.sign_message(seed, pub, "message en str")


# =====================================================================
# 4. VÉRIFICATION CROISÉE
# Signe avec l'un, vérifie avec l'autre, dans les deux sens.
# =====================================================================
@pytest.mark.parametrize("msg", MESSAGES)
def test_verification_croisee(msg):
    seed, pub = key_generation.generate_keypair()
    sig_scratch = signing.sign_message(seed, pub, msg)
    sig_lib = lib.sign(seed, msg)

    # signé par scratch -> vérifié par lib ET par scratch
    assert lib.verify(pub, msg, sig_scratch)
    assert verification.verify(pub, msg, sig_scratch)
    # signé par lib -> vérifié par scratch ET par lib
    assert verification.verify(pub, msg, sig_lib)
    assert lib.verify(pub, msg, sig_lib)


# =====================================================================
# 5. SIGNATURES INVALIDES : les deux implémentations doivent refuser
# =====================================================================
def _les_deux_refusent(pub, msg, sig):
    assert verification.verify(pub, msg, sig) is False
    assert lib.verify(pub, msg, sig) is False


def test_message_modifie():
    seed, pub = key_generation.generate_keypair()
    sig = signing.sign_message(seed, pub, b"message")
    _les_deux_refusent(pub, b"message modifie", sig)


def test_signature_modifiee_un_bit():
    """Inverser un seul bit n'importe où dans la signature doit la rendre invalide."""
    seed, pub = key_generation.generate_keypair()
    msg = b"message"
    sig = signing.sign_message(seed, pub, msg)
    for position in (0, 10, 31, 32, 50, 63):   # dans R et dans S
        mauvaise = bytearray(sig)
        mauvaise[position] ^= 0x01
        _les_deux_refusent(pub, msg, bytes(mauvaise))


def test_mauvaise_cle_publique():
    seed, pub = key_generation.generate_keypair()
    _, autre_pub = key_generation.generate_keypair()
    sig = signing.sign_message(seed, pub, b"msg")
    _les_deux_refusent(autre_pub, b"msg", sig)


def test_tailles_invalides():
    seed, pub = key_generation.generate_keypair()
    sig = signing.sign_message(seed, pub, b"msg")
    assert verification.verify(pub, b"msg", sig[:-1]) is False      # signature 63 octets
    assert verification.verify(pub, b"msg", sig + b"\x00") is False  # signature 65 octets
    assert verification.verify(pub[:-1], b"msg", sig) is False       # clé 31 octets


def test_malleabilite_S_plus_L():
    """
    S' = S + L donne la même équation mathématique mais S' >= L.
    La RFC 8032 impose de rejeter S >= L (sinon on peut fabriquer une 2e signature
    valide pour le même message : malléabilité). Les deux doivent refuser.
    """
    seed, pub = key_generation.generate_keypair()
    msg = b"message"
    sig = signing.sign_message(seed, pub, msg)
    S = int.from_bytes(sig[32:], "little")
    sig_malleable = sig[:32] + (S + L).to_bytes(32, "little")
    _les_deux_refusent(pub, msg, sig_malleable)


def test_cle_publique_petit_ordre_rejetee():
    """
    Le point neutre (0, 1) est d'ordre 1 : encodé = 01 00 ... 00.
    Ton verify le rejette explicitement (is_small_order).
    On ne teste que ton code : OpenSSL est plus permissif sur ce point.
    """
    identite = b"\x01" + b"\x00" * 31
    seed, pub = key_generation.generate_keypair()
    sig = signing.sign_message(seed, pub, b"msg")
    assert verification.verify(identite, b"msg", sig) is False


def test_point_non_decodable_rejete():
    """Un R aléatoire n'est pas forcément un point de la courbe : pas d'exception, juste False."""
    seed, pub = key_generation.generate_keypair()
    sig = signing.sign_message(seed, pub, b"msg")
    for octet in (0x02, 0x05, 0xFF):
        mauvaise = bytes([octet]) * 32 + sig[32:]
        assert verification.verify(pub, b"msg", mauvaise) is False


def test_verify_types_invalides():
    seed, pub = key_generation.generate_keypair()
    sig = signing.sign_message(seed, pub, b"msg")
    with pytest.raises(TypeError):
        verification.verify("pas des octets", b"msg", sig)
    with pytest.raises(TypeError):
        verification.verify(pub, "message en str", sig)
    with pytest.raises(TypeError):
        verification.verify(pub, b"msg", "signature en str")


# =====================================================================
# 6. TEST ALÉATOIRE (fuzzing léger) : beaucoup de cas aléatoires
# =====================================================================
def test_aleatoire_scratch_vs_lib():
    import secrets
    for _ in range(10):
        seed, pub = key_generation.generate_keypair()
        msg = secrets.token_bytes(secrets.randbelow(200))
        sig = signing.sign_message(seed, pub, msg)
        assert sig == lib.sign(seed, msg)
        assert verification.verify(pub, msg, sig)
        assert lib.verify(pub, msg, sig)


# =====================================================================
# 7. PERFORMANCE (à lancer avec -s pour voir l'affichage)
# =====================================================================
def _chrono(f, n):
    """Temps moyen en ms d'un appel de f, sur n répétitions."""
    t = time.perf_counter()
    for _ in range(n):
        f()
    return (time.perf_counter() - t) / n * 1000   # <- parenthèses importantes


def test_performance():
    seed, pub = key_generation.generate_keypair()
    msg = b"message de test"
    sig = lib.sign(seed, msg)

    t_sign_lib = _chrono(lambda: lib.sign(seed, msg), 200)
    t_sign_me = _chrono(lambda: signing.sign_message(seed, pub, msg), 5)
    t_ver_lib = _chrono(lambda: lib.verify(pub, msg, sig), 200)
    t_ver_me = _chrono(lambda: verification.verify(pub, msg, sig), 5)
    t_key_me = _chrono(lambda: key_generation.generate_keypair(), 5)
    t_key_lib = _chrono(lambda: lib.generate_keypair(), 200)

    print(f"\nGénération | lib : {t_key_lib:.3f} ms | scratch : {t_key_me:.3f} ms")
    print(f"Signature  | lib : {t_sign_lib:.3f} ms | scratch : {t_sign_me:.3f} ms")
    print(f"Vérif.     | lib : {t_ver_lib:.3f} ms | scratch : {t_ver_me:.3f} ms")
    print(f"Facteur    | signature x{t_sign_me / t_sign_lib:.0f} | vérification x{t_ver_me / t_ver_lib:.0f}")