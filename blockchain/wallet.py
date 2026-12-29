# Wallet a les responsabilites suivantes :
# creation des 2 cles publique et privee (selon le scheme ECDSA ou EdDSA)
# sauvegarde de la cle privee dans le dossier wallet/ et rechargement
# signature de la transaction
# c'est le SEUL fichier qui manipule la cle privee

import json
import os

from crypto_algos.ECDSA import signature_ecdsa
from crypto_algos.ECDSA.secp256k1 import n
from crypto_algos.ed25519 import key_generation, signing


class Wallet:

    def __init__(self, name, scheme, private_key, public_key):
        self.name = name
        self.scheme = scheme
        self.private_key = private_key
        self.public_key = public_key

    @staticmethod
    def generate_keypair(scheme):

        if scheme == "ECDSA":
            d, Q = signature_ecdsa.keygen()
            # cle publique compressee (33 octets) : 02/03 selon la parite de y, puis x
            public_key = bytes([2 + (Q[1] & 1)]) + Q[0].to_bytes(32, "big")
            return d, public_key

        if scheme == "EdDSA":
            return key_generation.generate_keypair()  # (seed, cle publique)

        raise ValueError("Unsupported signature scheme")



    @classmethod
    def create(cls, name, scheme):

        if scheme not in ("ECDSA", "EdDSA"):
            raise ValueError("Unsupported signature scheme")

        private_key, public_key = cls.generate_keypair(scheme)

        return cls(name, scheme, private_key, public_key)



    def save(self):
        # Wallet directory located beside this Python file
        base_dir = os.path.dirname(os.path.abspath(__file__))
        wallet_dir = os.path.join(base_dir, "wallet")

        os.makedirs(wallet_dir, exist_ok=True)

        # Convert keys to hexadecimal for JSON storage
        if isinstance(self.private_key, int):
            private_key_hex = self.private_key.to_bytes(32, "big").hex()
        else:
            private_key_hex = self.private_key.hex()

        data = {
            "name": self.name,
            "scheme": self.scheme,
            "private_key": private_key_hex,
            "public_key": self.public_key.hex()
        }

        filename = f"{self.name}_{self.public_key.hex()[:12]}.json"
        path = os.path.join(wallet_dir, filename)

        if os.path.exists(path):
            raise FileExistsError("This wallet already exists")

        with open(path, "w") as file:
            json.dump(data, file, indent=4)


    # recuperer lea cle privee
    @classmethod
    def load(cls, name, public_key_hex):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        filename = f"{name}_{public_key_hex[:12]}.json"
        path = os.path.join(base_dir, "wallet", filename)

        if not os.path.exists(path):
            raise FileNotFoundError(f"Wallet introuvable : {filename}")

        with open(path, "r", encoding="utf-8") as file:
            data = json.load(file)

        if data["scheme"] == "ECDSA":
            private_key = int(data["private_key"], 16)
        else:
            private_key = bytes.fromhex(data["private_key"])

        public_key = bytes.fromhex(data["public_key"])
        return cls(data["name"], data["scheme"], private_key, public_key)


    # on signe la transaction ici pour preserver la cle privee et pour que wallet soit le seul fichier a manipuler la cle privee
    # retourne la signature en hexadecimal (64 octets) pour pouvoir la mettre en JSON
    def sign(self, data):
        # 1er algorithme : ECDSA
        if self.scheme == "ECDSA":
            r, s = signature_ecdsa.sign(self.private_key, data)
            s = min(s, n - s)  # "low-s" : une seule signature acceptee par (r, s)
            return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()
        # 2e algorithme : EdDSA (Ed25519)
        return signing.sign_message(self.private_key, self.public_key, data).hex()
