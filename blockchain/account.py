
class Account:
    def __init__(self,name,public_key,initial_balance):
        self.name = name  # juste pour simplifier 
        self.public_key = public_key
        self.initial_balance = initial_balance  # donner un solde initial au comptes pour pouvoir faire la toute premiere transaction