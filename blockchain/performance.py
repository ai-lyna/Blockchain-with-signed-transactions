# Debit de validation d'un bloc : combien de transactions par seconde
# block.is_valid() peut verifier, en ECDSA puis en EdDSA
import statistics
import time

from blockchain.block import Block
from blockchain.transaction import Transaction
from blockchain.wallet import Wallet

TAILLES = [10, 100, 1000]  # nombre de transactions par bloc
REPETITIONS = 3            # on garde la mediane pour limiter le bruit


# construit un bloc de "nombre" transactions signees (pas chronometre)
def creer_bloc(scheme, nombre):
    expediteur = Wallet.create("expediteur", scheme)  # en memoire, rien sur le disque
    receveur = Wallet.create("receveur", scheme)

    transactions = []
    for nonce in range(1, nombre + 1):
        tx = Transaction(expediteur.public_key.hex(), receveur.public_key.hex(),
                         1, nonce, None, scheme)
        tx.signature = expediteur.sign(tx.data_to_sign())
        transactions.append(tx)

    bloc = Block(index=1, transactions=transactions, previous_hash="0" * 64, difficulty=3)
    bloc.mine()
    return bloc


# chronometre uniquement la validation du bloc
def mesurer(bloc):
    durees = []
    for _ in range(REPETITIONS):
        debut = time.perf_counter()
        valide = bloc.is_valid()
        durees.append(time.perf_counter() - debut)
        if not valide:
            raise RuntimeError("le bloc devrait etre valide")
    return statistics.median(durees)

# Affiche l'en-tête du tableau avec 5 colonnes :
    # - schema        : l'algorithme testé (ECDSA ou EdDSA)
    # - transactions  : nombre de transactions dans le bloc
    # - temps (s)     : temps total médian de validation du bloc en secondes
    # - ms / tx       : temps moyen pour valider 1 transaction en millisecondes
    # - tx / s        : débit (nombre de transactions validées par seconde)
def main():
    print(f"{'schema':8}{'transactions':>14}{'temps (s)':>12}{'ms / tx':>10}{'tx / s':>10}")
    for scheme in ("ECDSA", "EdDSA"):
        for nombre in TAILLES:
            duree = mesurer(creer_bloc(scheme, nombre))
            print(f"{scheme:8}{nombre:>14}{duree:>12.3f}"
                  f"{1000 * duree / nombre:>10.2f}{nombre / duree:>10.0f}", flush=True)


if __name__ == "__main__":
    main()