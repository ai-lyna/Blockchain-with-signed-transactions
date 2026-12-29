# Verifie que toute falsification de la chaine ou d'un compte est detectee.

import pytest


# prepare une chaine avec le genesis et deux blocs de deux transactions chacun
@pytest.fixture
def chaine_minee(chaine, comptes):
    for montant in (10, 20):  # deux blocs apres le genesis
        chaine.create_transaction(comptes["alice"], comptes["bob"], montant)
        chaine.create_transaction(comptes["bob"], comptes["charlie"], montant)
        chaine.mine_pending_transactions()
    return chaine


# une chaine construite normalement (3 blocs) doit etre valide
def test_chaine_valide(chaine_minee):
    assert len(chaine_minee.chain) == 3
    assert chaine_minee.is_chain_valid()


# attaque : changer le montant d'une transaction deja confirmee
def modifier_montant(c):
    c.chain[1].transactions[0].amount = 99

# attaque : changer l'ordre des transactions (la racine de Merkle ne correspond plus)
def inverser_transactions(c):
    c.chain[1].transactions.reverse()

# attaque : retirer un bloc du milieu de la chaine
def supprimer_un_bloc(c):
    del c.chain[1]

# attaque : remplacer le lien vers le bloc precedent
def casser_le_chainage(c):
    c.chain[2].previous_hash = "f" * 64

# attaque : miner un bloc avec une difficulte plus faible que celle de la chaine
def baisser_la_difficulte(c):
    c.chain[2].difficulty = 1
    c.chain[2].mine()

# attaque : modifier le premier bloc (son hash ne correspond plus)
def modifier_le_genesis(c):
    c.chain[0].timestamp += 1
    

# attaque : modifier un ancien bloc puis le reminer
def reminer_un_ancien_bloc(c):
    c.chain[1].timestamp += 1
    c.chain[1].mine()  # le bloc 2 pointe encore vers l'ancien hash


# chacune des attaques ci-dessus doit etre detectee par is_chain_valid
@pytest.mark.parametrize("attaque", [
    modifier_montant, inverser_transactions, supprimer_un_bloc, casser_le_chainage,
    baisser_la_difficulte, modifier_le_genesis, reminer_un_ancien_bloc,
])
def test_falsification_detectee(chaine_minee, attaque):
    attaque(chaine_minee)
    assert not chaine_minee.is_chain_valid()


# modifier directement le solde ou le nonce d'un compte doit etre detecte,
# car ils ne correspondent plus a l'historique des blocs
@pytest.mark.parametrize("attribut", ["balance", "nonce"])
def test_compte_modifie(chaine_minee, comptes, attribut):
    setattr(comptes["alice"], attribut, getattr(comptes["alice"], attribut) + 1)
    assert not chaine_minee.is_chain_valid()