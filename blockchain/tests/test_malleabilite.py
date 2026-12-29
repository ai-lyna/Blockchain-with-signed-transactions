# Test de la malleabilite des signatures : un attaquant modifie une signature
# La blockchain doit refuser la signature modifiee.

from crypto_algos.ECDSA import signature_ecdsa
from crypto_algos.ECDSA.secp256k1 import n
from blockchain.transaction import _decompresser

# ordre du groupe Ed25519
L = 2**252 + 27742317777372353535851937790883648493


# ECDSA : si (r, s) est valide, (r, n - s) l'est aussi mathematiquement ;
# la blockchain doit refuser cette deuxieme forme (regle "low-s")
def test_ecdsa_low_s(chaine, comptes):
    tx = chaine.create_transaction(comptes["alice"], comptes["bob"], 5)
    r = int.from_bytes(bytes.fromhex(tx.signature)[:32], "big")
    s = int.from_bytes(bytes.fromhex(tx.signature)[32:], "big")
    assert s <= n // 2  # le wallet produit toujours un s "bas"
    hash_original = tx.hash_transaction()

    # l'attaquant remplace s par n - s, sans connaitre la cle privee
    tx.signature = (r.to_bytes(32, "big") + (n - s).to_bytes(32, "big")).hex()

    # pour ECDSA seul, cette signature reste valide...
    Q = _decompresser(bytes.fromhex(tx.sender))
    assert signature_ecdsa.verify(Q, tx.data_to_sign(), (r, n - s), exiger_low_s=False)
    # ...et le hash de la transaction changerait...
    assert tx.hash_transaction() != hash_original
    # ...mais la blockchain la refuse
    assert not tx.verify_signature()


# EdDSA : remplacer S par S + L ne change pas l'equation de verification ;
# la signature doit etre refusee car S doit etre inferieur a L
def test_eddsa_s_plus_L(chaine, comptes):
    tx = chaine.create_transaction(comptes["bob"], comptes["alice"], 5)
    signature = bytes.fromhex(tx.signature)
    S = int.from_bytes(signature[32:], "little")  # Ed25519 est en little-endian

    tx.signature = (signature[:32] + (S + L).to_bytes(32, "little")).hex()

    assert not tx.verify_signature()