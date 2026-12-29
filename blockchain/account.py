# Account a les responsabilites suivantes :
# stocker les informations PUBLIQUES d'un compte (nom, cle publique, scheme)
# garder le solde de depart (initial_balance) et le solde actuel (balance)
# garder le nonce de la derniere transaction confirmee

class Account:
    def __init__(self,name,public_key,initial_balance,scheme):
        self.name = name  # juste pour simplifier 
        self.public_key = public_key  
        self.initial_balance = initial_balance 
        self.balance = initial_balance # donner un solde initial au comptes pour pouvoir faire la toute premiere transaction
        self.scheme= scheme # le schema uttiliser soit ECDSA ou EdDSA
        self.nonce = 0 # contient le numéro de la dernière transaction confirmée donc prochaine transaction sera nonce + 1
