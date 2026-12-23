# test pour une attaque par rejeu

import pytest


@pytest.mark.parametrize("nom", ["alice", "bob"])
def test_rejeu_apres_confirmation(chaine, comptes, nom):
    tx = chaine.create_transaction(comptes[nom], comptes["eve"], 10)
    chaine.mine_pending_transactions()

    assert tx.verify_signature()  # la signature reste vraie
    with pytest.raises(ValueError, match="nonce"):  # c'est le nonce qui protege
        chaine.verify_add_transaction(tx)
    assert comptes["eve"].balance == 20


def test_rejeu_dans_le_mempool(chaine, comptes):
    tx = chaine.create_transaction(comptes["alice"], comptes["bob"], 10)

    with pytest.raises(ValueError, match="nonce"):
        chaine.verify_add_transaction(tx)
    assert len(chaine.pending_transactions) == 1


def test_rejeu_avec_nonce_modifie(chaine, comptes):
    tx = chaine.create_transaction(comptes["alice"], comptes["bob"], 10)
    chaine.mine_pending_transactions()

    tx.nonce = 2  # la signature ne correspond plus
    with pytest.raises(ValueError, match="signature"):
        chaine.verify_add_transaction(tx)
