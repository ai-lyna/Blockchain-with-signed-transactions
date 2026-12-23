# conftest.py est charge automatiquement par pytest :
# les "fixtures" definies ici sont disponibles dans tous les fichiers de test
import pytest

import blockchain.wallet
from blockchain.blockchain import Blockchain
from main import creer_comptes


# les wallets des tests sont ecrits dans un dossier temporaire, pas dans le projet
@pytest.fixture(autouse=True)
def wallets_temporaires(tmp_path, monkeypatch):
    monkeypatch.setattr(blockchain.wallet, "__file__", str(tmp_path / "wallet.py"))


# 5 comptes neufs pour chaque test : un test ne peut pas en perturber un autre
@pytest.fixture
def comptes():
    return creer_comptes()


@pytest.fixture
def chaine(comptes):
    return Blockchain(list(comptes.values()), difficulty=3)
