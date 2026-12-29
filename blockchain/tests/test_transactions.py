# Verifie qu'une transaction valide est acceptee et que les transactions
# invalides sont refusees (montant, solde, compte, schema, double depense).

import pytest

from blockchain.transaction import Transaction


# une transaction valide entre dans le mempool, et les soldes ne changent
# qu'apres le minage (teste dans les deux sens : ECDSA et EdDSA)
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


# ajouter deux fois la meme transaction au mempool doit etre refuse
def test_rejeu_dans_le_mempool(chaine, comptes):
    tx = chaine.create_transaction(comptes["alice"], comptes["bob"], 10)

    with pytest.raises(ValueError, match="nonce"):
        chaine.verify_add_transaction(tx)
    assert len(chaine.pending_transactions) == 1


# renvoyer une transaction deja confirmee doit etre refuse (ECDSA et EdDSA),
# et le receveur ne doit etre credite qu'une seule fois
@pytest.mark.parametrize("nom", ["alice", "bob"])
def test_rejeu_apres_confirmation(chaine, comptes, nom):
    tx = chaine.create_transaction(comptes[nom], comptes["eve"], 10)
    chaine.mine_pending_transactions()

    assert tx.verify_signature()  # la signature reste vraie
    with pytest.raises(ValueError, match="nonce"):  # c'est le nonce qui protege
        chaine.verify_add_transaction(tx)
    assert comptes["eve"].balance == 20


# un montant nul ou negatif doit etre refuse
@pytest.mark.parametrize("montant", [0, -5])
def test_montant_nul_ou_negatif(chaine, comptes, montant):
    with pytest.raises(ValueError):
        chaine.create_transaction(comptes["alice"], comptes["bob"], montant)


# un montant decimal (2.5) doit etre refuse : seuls les entiers sont acceptes
def test_montant_non_entier(chaine, comptes):
    with pytest.raises(ValueError, match="entier"):
        chaine.create_transaction(comptes["alice"], comptes["bob"], 2.5)


# un compte ne peut pas s'envoyer de l'argent a lui-meme
def test_envoi_a_soi_meme(chaine, comptes):
    with pytest.raises(ValueError, match="different"):
        chaine.create_transaction(comptes["alice"], comptes["alice"], 5)


# eve a un solde de 10 : elle ne peut pas envoyer 11
def test_solde_insuffisant(chaine, comptes):
    with pytest.raises(ValueError, match="credit"):
        chaine.create_transaction(comptes["eve"], comptes["alice"], 11)


# double depense : alice a 100, elle ne peut pas mettre deux envois de 60
# en attente, meme si aucun n'est encore mine
def test_double_depense_dans_le_mempool(chaine, comptes):
    chaine.create_transaction(comptes["alice"], comptes["bob"], 60)
    with pytest.raises(ValueError, match="credit"):
        chaine.create_transaction(comptes["alice"], comptes["charlie"], 60)


# un expediteur ou un receveur non enregistre dans la chaine doit etre refuse
def test_compte_inconnu(comptes):
    from blockchain.blockchain import Blockchain
    # eve n'est pas enregistree dans cette chaine
    petite_chaine = Blockchain([comptes["alice"], comptes["bob"]], difficulty=2)

    with pytest.raises(ValueError, match="inconnu"):
        petite_chaine.create_transaction(comptes["eve"], comptes["alice"], 1)
    with pytest.raises(ValueError, match="inconnu"):
        petite_chaine.create_transaction(comptes["alice"], comptes["eve"], 1)


# le type de signature doit etre celui du compte expediteur
def test_schema_different_du_compte(chaine, comptes):
    tx = Transaction(comptes["alice"].public_key, comptes["bob"].public_key,
                     5, 1, "00" * 64, "EdDSA")  # alice utilise ECDSA
    with pytest.raises(ValueError, match="schema"):
        chaine.verify_add_transaction(tx)