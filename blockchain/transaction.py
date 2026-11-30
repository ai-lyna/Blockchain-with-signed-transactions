
import time

class Transaction:
    def __init__(self,sender,receiver,amount,nonce,signature,signature_type):
        self.sender = sender  # la cle public de l'expéditeur
        self.receiver = receiver  # la cle public du récepteur
        if amount > 0 :  # faire une verification que le montant soit positif
           self.amount = amount
        else :
            raise ValueError("the amount should be positive")
        
        self.nonce = nonce
        self.timestamp = time.time()
        self.signature = signature
        if signature_type in ("ECDSA", "EdDSA"):  # faire une verification que le type de signature est l un des algorithmes
            self.signature_type = signature_type
        else :
            raise ValueError("the signature type must be either ECDSA or EdDSA")