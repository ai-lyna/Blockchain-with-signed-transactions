# Wallet a les responsabilites suivantes :
# creation des 2 cles publique et privee (selon le scheme ECDSA ou EdDSA)
# sauvegarde de la cle privee dans le dossier wallet/ et rechargement
# signature de la transaction
# c'est le SEUL fichier qui manipule la cle privee

import secrets
import json
import os
import hashlib


class Wallet:

    N_SECP256K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

    def __init__(self, name, scheme, private_key, public_key):
        self.name = name
        self.scheme = scheme
        self.private_key = private_key
        self.public_key = public_key

    @staticmethod
    def public_from_private(scheme, priv):
        # TEMPORARY PLACEHOLDER - NOT REAL CRYPTOGRAPHY

        if scheme == "ECDSA":
            h = hashlib.sha256(
                b"ECDSA" + priv.to_bytes(32, "big")
            ).digest()

            return b"\x02" + h

        elif scheme == "EdDSA":
            return hashlib.sha256(b"EdDSA" + priv).digest()

        else:
            raise ValueError("Unsupported signature scheme")



    @staticmethod
    def generate_keypair(scheme):
        # TEMPORARY PLACEHOLDER - NOT REAL CRYPTOGRAPHY

        if scheme == "ECDSA":
            priv = 1 + secrets.randbelow(
                Wallet.N_SECP256K1 - 1
            )

        elif scheme == "EdDSA":
            priv = secrets.token_bytes(32)

        else:
            raise ValueError("Unsupported signature scheme")

        pub = Wallet.public_from_private(scheme, priv)

        return priv, pub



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
    def sign(self,data):
        # TODO : remplacer par la vraie signature ECDSA / EdDSA du coequipier
        return True
