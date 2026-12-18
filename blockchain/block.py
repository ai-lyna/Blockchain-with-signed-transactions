# Block a les responsabilites suivantes :
# regrouper une liste de transactions et la lier au bloc precedent (previous_hash) -> to review
# calculer la racine de Merkle des transactions (merkle_root)
# construire le header et calculer son hash (calculate_hash)
# la preuve de travail : trouver un hash qui respecte la difficulte (mine)
# verifier sa propre validite : Merkle, hash, preuve de travail, signatures (is_valid)

import time
import hashlib
import json


def merkle_root(list_hashes):

    # si la liste est vide le hash sera donc 0
    if len(list_hashes) == 0 :
        return hashlib.sha256(b"").hexdigest()

    leaves = [bytes.fromhex(x) for x in list_hashes]

    while len(leaves) > 1 :
        if len(leaves) % 2 == 1 :
            leaves.append(leaves[-1])

        next_level = []
        for x in range(0, len(leaves), 2):

            result = hashlib.sha256(leaves[x]+ leaves[x+1]).digest()
            next_level.append(result)

        leaves = next_level

    return leaves[0].hex()


class Block:
    def __init__(self,index,transactions,previous_hash, difficulty, timestamp=None, pow_nonce=0):

        # header du block
        self.index = index
        self.previous_hash = previous_hash  # le hash du block precendant
        self.timestamp = timestamp if timestamp is not None else time.time()
        self.difficulty = difficulty 
        self.pow_nonce = pow_nonce 

        # corps du block
        self.transactions = transactions  # la liste des transactions du block
        # extraire le hash de chaque transaction pour obtenir une liste des hashes des transaction non pas une liste des objets transaction
        self.merkle_root = merkle_root([x.hash_transaction() for x in transactions])

        self.hash = self.calculate_hash()  # le hash du block (en dernier : il a besoin de tout ce qui est au-dessus)


    # le header contient toutes les informations apart les transaction
    def header(self):
        return{
            "index": self.index,
            "previous_hash" : self.previous_hash,
            "timestamp" : self.timestamp,
            "difficulty" : self.difficulty,
            "merkle_root" : self.merkle_root,
            "pow_nonce" : self.pow_nonce 
        }


    # calculer le hash du header
    def calculate_hash(self):
        # serializer le header
        serialized_header = json.dumps(self.header(), sort_keys=True , separators=(",",":"))
        return hashlib.sha256(serialized_header.encode("utf-8")).hexdigest()


    # prevue du travail : on change le nonce j'usqu'a obtenir un hash qui respect la difficulte
    def mine(self):
        target = "0"* self.difficulty
        self.pow_nonce = 0
        self.hash = self.calculate_hash()
        while not self.hash.startswith(target):
            self.pow_nonce += 1 # a chaque fois on augmente le nonce et on re-calcule le hash pour obtenir le hash final
            self.hash = self.calculate_hash()

        return self.hash


    # validation du block creer
    def is_valid(self):
        if self.merkle_root != merkle_root([tx.hash_transaction() for tx in self.transactions]): return False
        if self.hash != self.calculate_hash(): return False
        if not self.hash.startswith("0" * self.difficulty): return False
        for tx in self.transactions:
            if not tx.verify_signature(): return False
        return True


    def to_dict(self):
        data = self.header()
        data["hash"] = self.hash
        data["transactions"] = [tx.to_dict() for tx in self.transactions]
        return data