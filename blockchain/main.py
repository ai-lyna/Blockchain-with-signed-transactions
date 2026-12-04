from blockchain.account_manager import create_account
from blockchain.blockchain import Blockchain
from blockchain.transaction import Transaction
from blockchain.wallet import Wallet


# verifier qu'une condition est vraie
def check(label, condition):
    print(("[OK]    " if condition else "[ECHEC] ") + label)


# verifier qu'une operation invalide est bien refusee
def check_rejected(label, action, expected_error=ValueError):
    try:
        action()
        check(label, False)
    except expected_error as error:
        check(f"{label} -> {error}", True)


def main():
    # creer deux comptes avec des schemas de signature differents
    alice = create_account("alice", 100, "ECDSA")
    bob = create_account("bob", 50, "EdDSA")
    chain = Blockchain([alice, bob])

    print("\n--- 1. Genesis et etat initial ---")
    # verifier que le bloc genesis est bien vide (transactions = [])
    check("genesis vide", len(chain.chain[0].transactions) == 0)
    # verifier que le hash du genesis respecte la difficulte
    check("genesis mine", chain.chain[0].hash.startswith("0" * chain.difficulty))
    # verifier que la chaine initiale est valide
    check("chaine valide au depart", chain.is_chain_valid())
    # verifier que le minage ne fait rien si le mempool est vide
    check("minage mempool vide retourne None", chain.mine_pending_transactions() is None)

    print("\n--- 2. Transactions normales et minage ---")
    # creer deux transactions valides mises en attente dans le mempool
    tx1 = chain.create_transaction(alice, bob, 30)
    tx2 = chain.create_transaction(bob, alice, 10)
    # verifier que les soldes confirmes ne changent pas avant le minage
    check("soldes inchanges avant minage", alice.balance == 100 and bob.balance == 50)
    # verifier que le solde disponible tient compte du mempool
    check("solde disponible alice = 70", chain.calculate_available_balance(alice.public_key) == 70)

    # miner le bloc pour confirmer les transactions
    chain.mine_pending_transactions()
    # verifier la mise a jour des soldes apres minage
    check("solde alice = 80", alice.balance == 80)
    check("solde bob = 70", bob.balance == 70)
    # verifier l'incrementation des nonces confirmes
    check("nonces = 1", alice.nonce == 1 and bob.nonce == 1)
    check("chaine valide apres minage", chain.is_chain_valid())

    print("\n--- 3. Rejet des transactions invalides ---")
    # refuser un montant negatif ou nul
    check_rejected("montant negatif",
                   lambda: chain.create_transaction(alice, bob, -5))
    check_rejected("montant nul",
                   lambda: chain.create_transaction(alice, bob, 0))

    # refuser un transfert vers soi-meme
    check_rejected("envoi a soi-meme",
                   lambda: chain.create_transaction(alice, alice, 5))

    # refuser une transaction si le solde est insuffisant
    check_rejected("solde insuffisant",
                   lambda: chain.create_transaction(alice, bob, 1000))

    # refuser une transaction si l'expediteur ou le receveur n'existe pas dans la chaine
    charlie = create_account("charlie", 100, "ECDSA")
    check_rejected("expediteur inconnu",
                   lambda: chain.create_transaction(charlie, alice, 10))
    check_rejected("receveur inconnu",
                   lambda: chain.create_transaction(alice, charlie, 10))

    # refuser une transaction dont le schema ne correspond pas au compte
    wrong_scheme_tx = Transaction(
        sender=alice.public_key,
        receiver=bob.public_key,
        amount=5,
        nonce=chain.calculate_next_nonce(alice.public_key),
        signature="dummy",
        signature_type="EdDSA"  # alice utilise ECDSA
    )
    check_rejected("schema incompatible avec le compte",
                   lambda: chain.verify_add_transaction(wrong_scheme_tx))

    # refuser une transaction avec un nonce saute (ex: nonce + 2 au lieu de nonce + 1)
    skipped_nonce_tx = Transaction(
        sender=alice.public_key,
        receiver=bob.public_key,
        amount=5,
        nonce=chain.calculate_next_nonce(alice.public_key) + 1,
        signature="dummy",
        signature_type="ECDSA"
    )
    check_rejected("nonce saute",
                   lambda: chain.verify_add_transaction(skipped_nonce_tx))

    print("\n--- 4. Attaque par rejeu et double depense ---")
    # refuser le rejeu d'une transaction deja confirmee dans un bloc
    check_rejected("rejeu d'une transaction confirmee",
                   lambda: chain.verify_add_transaction(tx1))

    # ajouter une transaction de 60 dans le mempool (il reste 20 disponibles a alice)
    pending_tx = chain.create_transaction(alice, bob, 60)
    # refuser le rejeu de cette transaction deja presente dans le mempool
    check_rejected("rejeu dans le mempool",
                   lambda: chain.verify_add_transaction(pending_tx))
    # refuser une deuxieme depense de 60 qui depasserait le solde disponible
    check_rejected("double depense de 60",
                   lambda: chain.create_transaction(alice, bob, 60))

    # miner la transaction valide et verifier les soldes
    chain.mine_pending_transactions()
    check("soldes = 20 et 130", alice.balance == 20 and bob.balance == 130)

    print("\n--- 5. Limite de 5 transactions par bloc ---")
    # creer 7 transactions en attente
    for _ in range(7):
        chain.create_transaction(bob, alice, 1)

    # miner deux blocs successifs (5 transactions puis 2 transactions)
    block_a = chain.mine_pending_transactions()
    block_b = chain.mine_pending_transactions()
    check("premier bloc : 5 transactions", len(block_a.transactions) == 5)
    check("second bloc : 2 transactions", len(block_b.transactions) == 2)
    check("mempool vide apres minage", chain.mine_pending_transactions() is None)
    check("chaine valide sur plusieurs blocs", chain.is_chain_valid())

    print("\n--- 6. Detection des falsifications ---")
    # modifier le montant d'une transaction deja minee
    tx = chain.chain[1].transactions[0]
    old_amount = tx.amount
    tx.amount = 99
    check("montant modifie detecte", not chain.is_chain_valid())
    tx.amount = old_amount

    # inverser l'ordre des transactions dans un bloc (test de la racine de Merkle)
    tx_first, tx_second = block_a.transactions[0], block_a.transactions[1]
    block_a.transactions[0], block_a.transactions[1] = tx_second, tx_first
    check("ordre des transactions modifie detecte", not chain.is_chain_valid())
    block_a.transactions[0], block_a.transactions[1] = tx_first, tx_second

    # casser le chainage en modifiant le previous_hash d'un bloc
    block = chain.chain[2]
    old_prev = block.previous_hash
    block.previous_hash = "f" * 64
    check("chainage modifie detecte", not chain.is_chain_valid())
    block.previous_hash = old_prev

    # baisser frauduleusement la difficulte d'un bloc et le re-miner
    old_diff, old_hash, old_pow = block_a.difficulty, block_a.hash, block_a.pow_nonce
    block_a.difficulty = 1
    block_a.mine()
    check("difficulte abaissee detectee", not chain.is_chain_valid())
    block_a.difficulty, block_a.hash, block_a.pow_nonce = old_diff, old_hash, old_pow

    # modifier le timestamp du bloc genesis
    genesis = chain.chain[0]
    old_ts = genesis.timestamp
    genesis.timestamp += 1
    check("genesis modifie detecte", not chain.is_chain_valid())
    genesis.timestamp = old_ts

    # injecter une transaction dans le bloc genesis et le re-miner
    old_g_hash, old_g_merkle, old_g_pow = genesis.hash, genesis.merkle_root, genesis.pow_nonce
    genesis.transactions.append(tx1)
    genesis.mine()
    check("transaction injectee dans genesis detectee", not chain.is_chain_valid())
    genesis.transactions.clear()
    genesis.hash, genesis.merkle_root, genesis.pow_nonce = old_g_hash, old_g_merkle, old_g_pow

    # modifier directement le solde d'un compte
    old_balance = alice.balance
    alice.balance += 500
    check("solde modifie detecte", not chain.is_chain_valid())
    alice.balance = old_balance

    # modifier directement le nonce d'un compte
    old_nonce = alice.nonce
    alice.nonce += 1
    check("nonce modifie detecte", not chain.is_chain_valid())
    alice.nonce = old_nonce

    # verifier que la chaine redevient valide apres restauration des donnees
    check("chaine valide apres restaurations", chain.is_chain_valid())

    print("\n--- 7. Persistance wallet et serialisation ---")
    # recharger le wallet d'alice depuis le disque et verifier sa cle publique
    loaded_alice = Wallet.load("alice", alice.public_key)
    check("wallet recharge correctement",
          loaded_alice.public_key.hex() == alice.public_key and loaded_alice.scheme == "ECDSA")

    # verifier qu'un wallet inexistant leve FileNotFoundError
    check_rejected("wallet inexistant refuse",
                   lambda: Wallet.load("inconnu", "00" * 32),
                   expected_error=FileNotFoundError)

    # verifier la conversion d'un bloc en dictionnaire
    block_dict = block_a.to_dict()
    check("serialisation to_dict complete",
          "hash" in block_dict and "merkle_root" in block_dict and len(block_dict["transactions"]) == 5)


    # TODO : decommenter une fois ECDSA et EdDSA integres pour tester les fausses signatures

if __name__ == "__main__":
    main()