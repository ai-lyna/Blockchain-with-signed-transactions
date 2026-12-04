# account_manager a les responsabilites suivantes :
# creer un compte complet en une seule fonction (create_account)
# creer le wallet (cles) puis le sauvegarder
# creer le compte public avec la cle publique du wallet
# garantir que le wallet et le compte sont toujours crees ensemble avec la meme cle publique

from .account import Account
from .wallet import Wallet

def create_account(name, initial_balance, scheme):

    # Generate the wallet
    wallet = Wallet.create(name, scheme)

    # Save the wallet locally
    wallet.save()

    # Create the public account using the wallet's public key
    account = Account(
        name,
        wallet.public_key.hex(),
        initial_balance,
        scheme
    )

    return account