# test pour des transactions valides et invalides

import pytest

from blockchain.transaction import Transaction


@pytest.mark.parametrize("expediteur, receveur", [("alice", "bob"), ("bob", "alice")])
def test_transaction_valide(chaine, comptes, expediteur, receveur):
    tx = chaine.create_transaction(comptes[expediteur], comptes[receveur], 30)

    assert tx.verify_signature()
    assert tx in chaine.pending_transactions
    # le solde confirme ne change pas avant le minage
    assert comptes[expediteur].balance == 100

    chaine.mine_pending_transactions()

    assert comptes[expediteur].balance == 70
    assert comptes[receveur].balance == 130


@pytest.mark.parametrize("montant", [0, -5])
def test_montant_nul_ou_negatif(chaine, comptes, montant):
    with pytest.raises(ValueError):
        chaine.create_transaction(comptes["alice"], comptes["bob"], montant)


def test_montant_non_entier(chaine, comptes):
    with pytest.raises(ValueError, match="entier"):
        chaine.create_transaction(comptes["alice"], comptes["bob"], 2.5)


def test_envoi_a_soi_meme(chaine, comptes):
    with pytest.raises(ValueError, match="different"):
        chaine.create_transaction(comptes["alice"], comptes["alice"], 5)


def test_solde_insuffisant(chaine, comptes):
    with pytest.raises(ValueError, match="credit"):
        chaine.create_transaction(comptes["eve"], comptes["alice"], 11)


def test_double_depense_dans_le_mempool(chaine, comptes):
    chaine.create_transaction(comptes["alice"], comptes["bob"], 60)
    with pytest.raises(ValueError, match="credit"):
        chaine.create_transaction(comptes["alice"], comptes["charlie"], 60)


def test_compte_inconnu(comptes):
    from blockchain.blockchain import Blockchain
    # eve n'est pas enregistree dans cette chaine
    petite_chaine = Blockchain([comptes["alice"], comptes["bob"]], difficulty=2)

    with pytest.raises(ValueError, match="inconnu"):
        petite_chaine.create_transaction(comptes["eve"], comptes["alice"], 1)
    with pytest.raises(ValueError, match="inconnu"):
        petite_chaine.create_transaction(comptes["alice"], comptes["eve"], 1)


def test_schema_different_du_compte(chaine, comptes):
    tx = Transaction(comptes["alice"].public_key, comptes["bob"].public_key,
                     5, 1, "00" * 64, "EdDSA")  # alice utilise ECDSA
    with pytest.raises(ValueError, match="schema"):
        chaine.verify_add_transaction(tx)
