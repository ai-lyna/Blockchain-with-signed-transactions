import time

class Block:
    def __init__(self,index,transactions,previous_hash):
        self.index = index 
        self.transactions = transactions  # la liste des transactions du block
        self.timestamp = time.time()
        self.previous_hash = previous_hash  # le hash du block precendant
        self.merkle_root = None # le merkle tree n'est pas implementer pour l instant ou va le faire apres
        self.nonce = 0
        self.hash = None  # le hash n'est pas implementer pour l instant ou va le faire apres