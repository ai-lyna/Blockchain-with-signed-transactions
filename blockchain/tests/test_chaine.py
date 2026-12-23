# test pour la validite de la chaine complete

import pytest

@pytest.fixture
def chaine_minee(chaine, comptes):
    for montant in (10, 20):  # deux blocs apres le genesis
        chaine.create_transaction(comptes["alice"], comptes["bob"], montant)
        chaine.create_transaction(comptes["bob"], comptes["charlie"], montant)
        chaine.mine_pending_transactions()
    return chaine


def test_chaine_valide(chaine_minee):
    assert len(chaine_minee.chain) == 3
    assert chaine_minee.is_chain_valid()


def modifier_montant(c):
    c.chain[1].transactions[0].amount = 99

def inverser_transactions(c):
    c.chain[1].transactions.reverse()

def supprimer_un_bloc(c):
    del c.chain[1]

def casser_le_chainage(c):
    c.chain[2].previous_hash = "f" * 64

def baisser_la_difficulte(c):
    c.chain[2].difficulty = 1
    c.chain[2].mine()

def modifier_le_genesis(c):
    c.chain[0].timestamp += 1

def reminer_un_ancien_bloc(c):
    c.chain[1].timestamp += 1
    c.chain[1].mine()  # le bloc 2 pointe encore vers l'ancien hash


@pytest.mark.parametrize("attaque", [
    modifier_montant, inverser_transactions, supprimer_un_bloc, casser_le_chainage,
    baisser_la_difficulte, modifier_le_genesis, reminer_un_ancien_bloc,
])
def test_falsification_detectee(chaine_minee, attaque):
    attaque(chaine_minee)
    assert not chaine_minee.is_chain_valid()


@pytest.mark.parametrize("attribut", ["balance", "nonce"])
def test_compte_modifie(chaine_minee, comptes, attribut):
    setattr(comptes["alice"], attribut, getattr(comptes["alice"], attribut) + 1)
    assert not chaine_minee.is_chain_valid()
