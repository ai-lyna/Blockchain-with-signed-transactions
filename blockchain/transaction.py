# Transaction a les responsabilites suivantes :
# decrire un transfert (expediteur, receveur, montant, nonce, timestamp, signature)
# verifier ses propres donnees (montant positif, type de signature valide)
# preparer les donnees a signer (data_to_sign), signature exclue
# verifier la signature avec la cle publique de l'expediteur (verify_signature)
# calculer son hash (hash_transaction), signature incluse

import hashlib
import json
import time

from crypto_algos.ECDSA import signature_ecdsa
from crypto_algos.ECDSA.secp256k1 import p, n
from crypto_algos.ed25519.verification import verify as eddsa_verify


# retrouve le point (x, y) a partir d'une cle publique ECDSA compressee
def _decompresser(public_key):
    if len(public_key) != 33 or public_key[0] not in (2, 3):
        return None
    x = int.from_bytes(public_key[1:], "big")
    if x >= p:
        return None
    y2 = (pow(x, 3, p) + 7) % p
    y = pow(y2, (p + 1) // 4, p)
    if y * y % p != y2:
        return None
    if y & 1 != public_key[0] & 1:
        y = p - y
    return (x, y)


class Transaction:
    def __init__(self,sender,receiver,amount,nonce,signature,signature_type, timestamp=None):
        self.sender = sender  # la cle public de l'expéditeur
        self.receiver = receiver  # la cle public du récepteur
        
        if amount > 0 :  # faire une verification que le montant soit positif
           self.amount = amount
        else :
            raise ValueError("the amount should be positive")
        
        self.nonce = nonce # i should modify it so ca augmente tout seule
        self.timestamp = timestamp if timestamp is not None else time.time() # pour ne pas avoir le problem que le timestamp se regenere a chaque fois
        self.signature = signature
        if signature_type in ("ECDSA", "EdDSA"):  # faire une verification que le type de signature est l un des algorithmes
            self.signature_type = signature_type
        else :
            raise ValueError("the signature type must be either ECDSA or EdDSA")



    # convertir nos donnees de transaction en dictionnaire
    def to_dict(self,include_signature=True) :

        data = {
            "sender" : self.sender,
            "receiver" : self.receiver,
            "amount" : self.amount,
            "nonce" : self.nonce,
            "timestamp" : self.timestamp,
            "signature_type" : self.signature_type
        }

        if include_signature :
            data["signature"] = self.signature

        return data



    # preparation des donnees qui seront signee
    def data_to_sign(self):

        data = self.to_dict(include_signature=False)
        serialized_data = json.dumps( data, sort_keys=True , separators=(",", ":"))
        # les donnees sont transforme en format byte pour la signature
        return serialized_data.encode("utf-8")

    

    # verifie la signature avec la cle publique de l'expediteur (self.sender, en hexadecimal)
    # retourne True ou False, ne leve pas d'exception sur des donnees invalides
    def verify_signature(self):
        try:
            public_key = bytes.fromhex(self.sender)
            signature = bytes.fromhex(self.signature)
        except (TypeError, ValueError):
            return False

        if len(signature) != 64:
            return False

        if self.signature_type == "EdDSA":
            return eddsa_verify(public_key, self.data_to_sign(), signature)

        if self.signature_type == "ECDSA":
            Q = _decompresser(public_key)
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            if Q is None or s > n // 2:
                return False
            return signature_ecdsa.verify(Q, self.data_to_sign(), (r, s))

        return False


    # calculer le hash de la transaction apres signature
    def hash_transaction(self):

        signed_data = self.to_dict(include_signature=True)
        serialized_signed_data = json.dumps( signed_data, sort_keys=True , separators=(",",":"))
        transaction_hash = hashlib.sha256(serialized_signed_data.encode("utf-8")).hexdigest()

        return transaction_hash
