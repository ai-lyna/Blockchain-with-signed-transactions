from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

def generate_keypair():
    """retourne (Seed , Publickey) chacun sur 32 octets"""
    private_key = Ed25519PrivateKey.generate()
    seed = private_key.private_bytes(
        serialization.Encoding.Raw,#Definit le type d'encodage : octets bruts.
        serialization.PrivateFormat.Raw,#Definit le format de la clé privée : octets bruts.
        serialization.NoEncryption()
    ) #permet de récupérer la seed (clé privée) sur 32 octets  
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )#permet de récupérer la clé publique sur 32 octets

    return seed, public_key

def public_from_seed(seed):
    """retourne la cle publique correspondante à la seed"""
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )

def sign(seed, message):
    """retourne la signature du message avec la seed"""
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    signature = private_key.sign(message)
    return signature

def verify(public_key, message, signature):
    """Fonction de verification d'une signature avec la cle publique et le message."""
    try:
        public_key_obj = Ed25519PublicKey.from_public_bytes(public_key)
        public_key_obj.verify(signature, message)
        return True
    except InvalidSignature:
        return False
    except Exception as e:
        raise ValueError(f"Erreur lors de la vérification de la signature : {e}")