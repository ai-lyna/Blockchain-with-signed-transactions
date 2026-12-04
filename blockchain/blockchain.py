# Blockchain a les responsabilites suivantes :
# creer le bloc genesis et garder la chaine de blocs
# garder les comptes (solde et nonce confirmes) et les transactions en attente (mempool)
# creer une transaction avec le bon nonce (create_transaction)
# verifier une transaction par rapport a l'etat de la chaine : comptes, scheme, nonce, solde
# calculer le prochain nonce et le solde disponible (en comptant le mempool)
# selectionner les transactions, creer le bloc, le faire miner et l'ajouter a la chaine
# mettre a jour les soldes et les nonces apres chaque bloc (update_accounts)
# verifier toute la chaine : chainage, difficulte, rejeu des transactions (is_chain_valid)

from .block import Block
from .transaction import Transaction
from .wallet import Wallet

class Blockchain:
    def __init__(self, accounts, difficulty=3, max_transactions=5):

        # Liste des comptes pour pouvoir mettre a jour le solde et le nonce de chaque compte
        self.accounts = {
            account.public_key: account for account in accounts
        }

        self.difficulty = difficulty  # La difficulte des blocs
        self.max_transactions = max_transactions  # Le nombre maximum de transactions qu'un bloc peut contenir

        self.pending_transactions = []  # Liste des transactions en attente (mempool), vide au depart
        self.chain = [self.create_genesis_block()]  # La chaine commence toujours par le bloc Genesis


    # Creer le premier bloc de la chaine : aucune transaction et aucun bloc precedent
    def create_genesis_block(self):
        genesis = Block(
            index=0,
            transactions=[],
            previous_hash="0" * 64,
            difficulty=self.difficulty
        )

        genesis.mine()  # Faire miner le bloc Genesis
        return genesis



    # Creer une nouvelle transaction entre deux comptes
    def create_transaction(self, sender_account, receiver_account, amount):

        # Verifier que l'expediteur existe avant de chercher son nonce
        if sender_account.public_key not in self.accounts:
            raise ValueError("expediteur ou receveur inconnu")

        # Recuperer le prochain nonce grace a la fonction calculate_next_nonce
        nonce = self.calculate_next_nonce(sender_account.public_key)

        # Creer l'objet Transaction
        transaction = Transaction(
            sender=sender_account.public_key,
            receiver=receiver_account.public_key,
            amount=amount,
            nonce=nonce,
            signature=None,
            signature_type=sender_account.scheme
        )

        # Ouvrir le wallet de l'expediteur et signer la transaction
        wallet = Wallet.load(sender_account.name, sender_account.public_key)
        transaction.signature = wallet.sign(transaction.data_to_sign())

        # Verifier la validite de la transaction et l'ajouter au mempool
        self.verify_add_transaction(transaction)

        return transaction


    # Verifier la transaction puis l'ajouter aux transactions en attente
    def verify_add_transaction(self, transaction):

        # Verification de la validite des elements de la transaction
        if type(transaction.amount) is not int:
            raise ValueError("le montant doit etre un entier")

        if transaction.amount <= 0:
            raise ValueError("le montant de la transaction devrait etre positif")

        if transaction.signature_type not in ("ECDSA", "EdDSA"):
            raise ValueError("le type de signature doit etre soit ECDSA ou EdDSA")

        if transaction.sender == transaction.receiver:
            raise ValueError("l'expediteur doit etre different du receveur")

        # Verification de l'existence des comptes et du schema avant la signature
        if transaction.sender not in self.accounts or transaction.receiver not in self.accounts:
            raise ValueError("expediteur ou receveur inconnu")

        if transaction.signature_type != self.accounts[transaction.sender].scheme:
            raise ValueError("le type de signature ne correspond pas au schema de l'expediteur")

        # Verification cryptographique, du nonce et du solde disponible
        if not transaction.verify_signature():
            raise ValueError("la signature de la transaction est fausse")

        if transaction.nonce != self.calculate_next_nonce(transaction.sender):
            raise ValueError("cette transaction a deja ete faite / nonce incorrect")

        if transaction.amount > self.calculate_available_balance(transaction.sender):
            raise ValueError("l'expediteur n'a pas assez de credit")

        # Toutes les verifications sont passees : ajout de la transaction au mempool
        self.pending_transactions.append(transaction)



    # Calculer le nonce prochain pour la prochaine transaction de l'expediteur
    def calculate_next_nonce(self, public_key):

        last_nonce = self.accounts[public_key].nonce  # Dernier nonce confirme

        # Prendre en compte les transactions deja en attente dans le mempool
        for x in self.pending_transactions:
            if x.sender == public_key:
                last_nonce = x.nonce

        return last_nonce + 1



    # Calculer le solde disponible en tenant compte des transactions en attente
    # la fonction empeche la double depense tant que les transactions ne sont pas encore minees
    def calculate_available_balance(self, public_key):

        balance = self.accounts[public_key].balance

        for x in self.pending_transactions:

            # Soustraire les montants envoyes par le compte
            if x.sender == public_key:
                balance -= x.amount

        return balance


    # Calculer le nouveau solde et le nonce des comptes apres l'ajout d'un bloc
    def update_accounts(self, selected_transactions):

        for x in selected_transactions:
            sender = self.accounts[x.sender]
            receiver = self.accounts[x.receiver]

            sender.balance -= x.amount
            receiver.balance += x.amount

            sender.nonce = x.nonce  # Mettre a jour le nonce confirme de l'expediteur



    # Miner les transactions en attente et les ajouter a la blockchain
    def mine_pending_transactions(self):

        # S'il n'y a aucune transaction en attente, retourner None
        if len(self.pending_transactions) == 0:
            return None

        # Selectionner les transactions en attente sans depasser le nombre maximum autorise par bloc
        selected_transactions = self.pending_transactions[:self.max_transactions]

        # Creation d'un nouveau bloc (le Genesis Block existe toujours, donc chain[-1] est accessible)
        block = Block(
            index=len(self.chain),
            transactions=selected_transactions,
            previous_hash=self.chain[-1].hash,
            difficulty=self.difficulty
        )

        # Faire miner le bloc (Proof of Work)
        block.mine()

        # Verification du bloc mine
        if not block.is_valid():
            raise ValueError("le bloc mine n'est pas valide")

        # Ajouter le bloc a la chaine une fois qu'il est valide
        self.chain.append(block)

        # Mettre a jour les soldes et les nonces des comptes apres confirmation des transactions
        self.update_accounts(selected_transactions)

        # Supprimer les transactions qui ont ete inserees dans le bloc de la liste des transactions en attente
        self.pending_transactions = self.pending_transactions[len(selected_transactions):]

        return block
 


    def is_chain_valid(self):
        # verifier le bloc genesis
        genesis = self.chain[0]
        if (genesis.index != 0
                or genesis.previous_hash != "0" * 64
                or len(genesis.transactions) != 0
                or genesis.difficulty != self.difficulty
                or not genesis.is_valid()):
            return False 

        # verifier chaque bloc
        for i in range(1,len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i-1]

            if current.index != i :
                return False
            if current.previous_hash != previous.hash :
                return False
            if current.difficulty != self.difficulty :
                return False
            if len(current.transactions) > self.max_transactions :
                return False
            if not current.is_valid() :
                return False

        # re-verifier les transactions, les soldes et les nonces
        balances = {key : account.initial_balance for key , account in self.accounts.items()}
        nonces = { key : 0 for key in self.accounts}

        for block in self.chain[1:] :
            for x in block.transactions :

                if x.sender not in balances or x.receiver not in balances :
                    return False
                if x.sender == x.receiver:
                    return False
                if x.amount <= 0:
                    return False
                if x.signature_type != self.accounts[x.sender].scheme:
                    return False
                if x.nonce != nonces[x.sender] +1 :
                    return False
                if x.amount > balances[x.sender] :
                    return False

                balances[x.sender] -= x.amount
                balances[x.receiver] += x.amount
                nonces[x.sender] = x.nonce 


        # resulta de la re-verification doit correspendre a l'etat actuel des comptes
        for key, account in self.accounts.items():
            if balances[key] != account.balance or nonces[key] != account.nonce :
                return False


        return True