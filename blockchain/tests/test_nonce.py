# Verifie le nonce de compte : il augmente a chaque transaction et un nonce
# faux ou deja utilise est refuse.

import pytest

from blockchain.transaction import Transaction
from blockchain.wallet import Wallet


# transaction correctement signee mais avec un nonce choisi a la main
def signer_avec_nonce(comptes, nonce):
    alice = comptes["alice"]
    tx = Transaction(alice.public_key, comptes["bob"].public_key, 5, nonce, None, "ECDSA")
    tx.signature = Wallet.load("alice", alice.public_key).sign(tx.data_to_sign())
    return tx


# le nonce augmente de 1 a chaque transaction, mais celui du compte
# n'est mis a jour qu'apres le minage du bloc
def test_nonce_augmente(chaine, comptes):
    tx1 = chaine.create_transaction(comptes["alice"], comptes["bob"], 1)
    tx2 = chaine.create_transaction(comptes["alice"], comptes["bob"], 1)

    assert (tx1.nonce, tx2.nonce) == (1, 2)
    assert comptes["alice"].nonce == 0  # rien n'est confirme

    chaine.mine_pending_transactions()

    assert comptes["alice"].nonce == 2
    assert chaine.calculate_next_nonce(comptes["alice"].public_key) == 3


# nouvelle transaction bien signee, mais avec un nonce deja utilise
# (soit encore dans le mempool, soit deja confirme dans un bloc)
@pytest.mark.parametrize("confirme", [False, True], ids=["mempool", "bloc"])
def test_reutilisation_ancien_nonce(chaine, comptes, confirme):
    chaine.create_transaction(comptes["alice"], comptes["bob"], 1)  # nonce 1
    if confirme:
        chaine.mine_pending_transactions()

    tx = signer_avec_nonce(comptes, 1)  # montant 5 : transaction differente
    assert tx.verify_signature()

    with pytest.raises(ValueError, match="nonce"):
        chaine.verify_add_transaction(tx)


# le premier nonce attendu est 1 : les valeurs 0, 2 et 10 doivent etre refusees
@pytest.mark.parametrize("nonce", [0, 2, 10])
def test_mauvais_nonce(chaine, comptes, nonce):
    # la signature est bonne : seul le nonce est faux
    tx = signer_avec_nonce(comptes, nonce)
    assert tx.verify_signature()

    with pytest.raises(ValueError, match="nonce"):
        chaine.verify_add_transaction(tx)


# chaque compte a son propre compteur : la transaction d'alice
# n'augmente pas le nonce de bob
def test_nonces_independants(chaine, comptes):
    chaine.create_transaction(comptes["alice"], comptes["bob"], 1)
    tx = chaine.create_transaction(comptes["bob"], comptes["alice"], 1)

    assert tx.nonce == 1


# modifier le nonce pour rejouer une transaction invalide sa signature
def test_rejeu_avec_nonce_modifie(chaine, comptes):
    tx = chaine.create_transaction(comptes["alice"], comptes["bob"], 10)
    chaine.mine_pending_transactions()

    tx.nonce = 2  # la signature ne correspond plus
    with pytest.raises(ValueError, match="signature"):
        chaine.verify_add_transaction(tx)