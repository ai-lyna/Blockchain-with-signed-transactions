# Verifie que les fausses signatures sont refusees : signature modifiee ou
# mal formee, mauvaise cle, donnees changees apres la signature.

import pytest

from blockchain.wallet import Wallet

# (expediteur, autre compte avec le meme schema, receveur)
CAS = [("alice", "charlie", "eve"), ("bob", "david", "eve")]


# fonction utilitaire : cree une transaction valide de 5
def creer(chaine, comptes, nom, receveur):
    return chaine.create_transaction(comptes[nom], comptes[receveur], 5)


# un seul bit change dans la signature suffit a la rendre invalide
@pytest.mark.parametrize("nom, autre, receveur", CAS)
def test_signature_modifiee(chaine, comptes, nom, autre, receveur):
    tx = creer(chaine, comptes, nom, receveur)
    octets = bytearray.fromhex(tx.signature)
    octets[10] ^= 1  # on change un seul bit
    tx.signature = octets.hex()

    assert not tx.verify_signature()


# une transaction signee avec la cle privee d'un autre compte doit etre refusee
@pytest.mark.parametrize("nom, autre, receveur", CAS)
def test_signature_avec_la_cle_d_un_autre(chaine, comptes, nom, autre, receveur):
    tx = creer(chaine, comptes, nom, receveur)
    faux_wallet = Wallet.load(autre, comptes[autre].public_key)
    tx.signature = faux_wallet.sign(tx.data_to_sign())

    assert not tx.verify_signature()


# modifier le montant, le receveur, le nonce ou le timestamp apres la
# signature doit la rendre invalide
@pytest.mark.parametrize("nom, autre, receveur", CAS)
@pytest.mark.parametrize("champ", ["amount", "receiver", "nonce", "timestamp"])
def test_donnee_modifiee_apres_signature(chaine, comptes, nom, autre, receveur, champ):
    tx = creer(chaine, comptes, nom, receveur)
    nouvelles_valeurs = {
        "amount": 9,
        "receiver": comptes[autre].public_key,
        "nonce": tx.nonce + 1,
        "timestamp": tx.timestamp + 1,
    }
    setattr(tx, champ, nouvelles_valeurs[champ])

    assert not tx.verify_signature()


# signature absente, vide, non hexadecimale, trop courte ou remplie de
# valeurs fausses : la verification retourne False sans planter
@pytest.mark.parametrize("nom", ["alice", "bob"])
@pytest.mark.parametrize("signature", [None, "", "pas de l'hexa", "00" * 10, "00" * 64, "ff" * 64])
def test_signature_mal_formee(chaine, comptes, nom, signature):
    tx = creer(chaine, comptes, nom, "eve")
    tx.signature = signature

    # doit retourner False sans lever d'exception
    assert tx.verify_signature() is False