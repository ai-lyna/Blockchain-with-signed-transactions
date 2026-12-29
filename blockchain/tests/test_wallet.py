# test pour le sauvegarde et rechargement des wallets

import pytest
from blockchain.wallet import Wallet

# un wallet sauvegarde puis recharge garde la meme cle publique et le meme
# schema (ECDSA pour alice, EdDSA pour bob)
@pytest.mark.parametrize("nom", ["alice", "bob"])
def test_rechargement(comptes, nom):
    wallet = Wallet.load(nom, comptes[nom].public_key)

    assert wallet.public_key.hex() == comptes[nom].public_key
    assert wallet.scheme == comptes[nom].scheme


# charger un wallet qui n'existe pas doit lever FileNotFoundError
def test_wallet_inexistant():
    with pytest.raises(FileNotFoundError):
        Wallet.load("inconnu", "00" * 32)