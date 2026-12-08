import pytest
from fastapi.testclient import TestClient

from coffre import api
from coffre.journal import pseudonyme
from coffre.securite import hacher_mot_de_passe
from coffre.stockage import Memoire

MDP = "mot-de-passe-de-test-1234"
PDF = b"%PDF-1.7\n%test\n"


@pytest.fixture
def client():
    api.app.state.stockage = Memoire()
    return TestClient(api.app)


def creer_agent(client, email: str) -> dict:
    s = client.app.state.stockage
    s.ecrire("agents/" + pseudonyme(email), {"id": email.split("@")[0], "email": email, "mot_de_passe": hacher_mot_de_passe(MDP)})
    jeton = client.post("/auth/connexion", json={"email": email, "mot_de_passe": MDP}).json()["jeton"]
    return {"Authorization": f"Bearer {jeton}"}


@pytest.fixture
def alice(client):
    return creer_agent(client, "alice@portelune.test")


@pytest.fixture
def bob(client):
    return creer_agent(client, "bob@portelune.test")


@pytest.fixture
def dossier_alice(client, alice):
    r = client.post("/dossiers", json={"reference_candidat": "CAND-001"}, headers=alice)
    corps = r.json()
    jeton = corps["lien_depot"].rsplit("/", 1)[1]
    depot = client.post(f"/depot/{jeton}", files={"fichier": ("x.pdf", PDF, "application/pdf")}, data={"piece": "identite"})
    return {"id": corps["id"], "jeton": jeton, "document": depot.json()["recu"]}
