from blockchain.account_manager import create_account
from blockchain.blockchain import Blockchain


# les 5 comptes du projet (utilises par la demo ET par les tests)
def creer_comptes():
    return {
        "alice": create_account("alice", 100, "ECDSA"),
        "bob": create_account("bob", 100, "EdDSA"),
        "charlie": create_account("charlie", 50, "ECDSA"),
        "david": create_account("david", 50, "EdDSA"),
        "eve": create_account("eve", 10, "ECDSA"),
    }


# petite demonstration : les verifications sont dans blockchain/tests
def main():
    comptes = creer_comptes()
    chaine = Blockchain(list(comptes.values()))

    chaine.create_transaction(comptes["alice"], comptes["bob"], 30)
    chaine.create_transaction(comptes["bob"], comptes["charlie"], 10)
    chaine.create_transaction(comptes["david"], comptes["eve"], 5)
    chaine.mine_pending_transactions()

    for nom, compte in comptes.items():
        print(f"{nom:8} ({compte.scheme}) solde = {compte.balance}, nonce = {compte.nonce}")
    print("chaine valide :", chaine.is_chain_valid())


if __name__ == "__main__":
    main()
