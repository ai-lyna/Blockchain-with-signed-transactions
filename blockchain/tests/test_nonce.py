# test sur le nonce de compte

import pytest

from blockchain.transaction import Transaction
from blockchain.wallet import Wallet


# transaction correctement signee mais avec un nonce choisi a la main
def signer_avec_nonce(comptes, nonce):
    alice = comptes["alice"]
    tx = Transaction(alice.public_key, comptes["bob"].public_key, 5, nonce, None, "ECDSA")
    tx.signature = Wallet.load("alice", alice.public_key).sign(tx.data_to_sign())
    return tx


def test_nonce_augmente(chaine, comptes):
    tx1 = chaine.create_transaction(comptes["alice"], comptes["bob"], 1)
    tx2 = chaine.create_transaction(comptes["alice"], comptes["bob"], 1)

    assert (tx1.nonce, tx2.nonce) == (1, 2)
    assert comptes["alice"].nonce == 0  # rien n'est confirme

    chaine.mine_pending_transactions()

    assert comptes["alice"].nonce == 2
    assert chaine.calculate_next_nonce(comptes["alice"].public_key) == 3


@pytest.mark.parametrize("nonce", [0, 2, 10])
def test_mauvais_nonce(chaine, comptes, nonce):
    # la signature est bonne : seul le nonce est faux
    tx = signer_avec_nonce(comptes, nonce)
    assert tx.verify_signature()

    with pytest.raises(ValueError, match="nonce"):
        chaine.verify_add_transaction(tx)


def test_nonces_independants(chaine, comptes):
    chaine.create_transaction(comptes["alice"], comptes["bob"], 1)
    tx = chaine.create_transaction(comptes["bob"], comptes["alice"], 1)

    assert tx.nonce == 1
