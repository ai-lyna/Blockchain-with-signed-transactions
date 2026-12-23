# test pour la validite d'un bloc

from blockchain.block import merkle_root


def miner_un_bloc(chaine, comptes):
    chaine.create_transaction(comptes["alice"], comptes["bob"], 5)
    chaine.create_transaction(comptes["bob"], comptes["charlie"], 5)
    return chaine.mine_pending_transactions()


def test_bloc_valide(chaine, comptes):
    bloc = miner_un_bloc(chaine, comptes)

    assert bloc.is_valid()
    assert bloc.hash.startswith("0" * chaine.difficulty)


def test_limite_de_transactions(chaine, comptes):
    for _ in range(7):
        chaine.create_transaction(comptes["alice"], comptes["bob"], 1)

    assert len(chaine.mine_pending_transactions().transactions) == 5
    assert len(chaine.mine_pending_transactions().transactions) == 2
    assert chaine.mine_pending_transactions() is None


def test_fausse_signature_meme_apres_reminage(chaine, comptes):
    bloc = miner_un_bloc(chaine, comptes)
    bloc.transactions[0].signature = "00" * 64

    # l'attaquant recalcule la racine de Merkle et refait la preuve de travail
    bloc.merkle_root = merkle_root([tx.hash_transaction() for tx in bloc.transactions])
    bloc.mine()

    assert not bloc.is_valid()  # seule la verification des signatures le detecte
