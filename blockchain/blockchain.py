
class Blockchain :
    def __init__(self,difficulty = 3):
        self.chain = []  # liste des block verifies ajoute a la chaine
        self.pending_transactions = [] # liste des transactions qui sont en attentes
        self.accounts = {}  # liste des comptes et leur solde
        self.difficulty = difficulty  # la difficulte des blocs

