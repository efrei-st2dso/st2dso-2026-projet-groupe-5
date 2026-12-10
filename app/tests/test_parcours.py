from datetime import timedelta

from coffre import api
from coffre.purge import purger
from tests.conftest import MDP, PDF


def test_sante(client):
    assert client.get("/health").json()["status"] == "ok"


def test_connexion_echouee_journalisee_sans_email(client, alice, capsys):
    r = client.post("/auth/connexion", json={"email": "alice@portelune.test", "mot_de_passe": "faux"})
    assert r.status_code == 401
    sortie = capsys.readouterr().out
    assert '"evenement": "connexion_echouee"' in sortie
    assert "alice@portelune.test" not in sortie


def test_compte_inconnu_meme_reponse(client):
    r = client.post("/auth/connexion", json={"email": "inconnu@portelune.test", "mot_de_passe": MDP})
    assert r.status_code == 401


def test_parcours_complet(client, alice, dossier_alice):
    detail = client.get(f"/dossiers/{dossier_alice['id']}", headers=alice).json()
    assert detail["documents"] == [dossier_alice["document"]]
    doc = client.get(f"/dossiers/{dossier_alice['id']}/documents/{dossier_alice['document']}", headers=alice)
    assert doc.content == PDF
    assert doc.headers["content-disposition"].startswith("attachment")
    assert doc.headers["x-content-type-options"] == "nosniff"
    decision = client.post(f"/dossiers/{dossier_alice['id']}/decision", json={"decision": "non_retenu"}, headers=alice)
    assert decision.json()["statut"] == "non_retenu"
    # Après la décision, le lien de dépôt ne fonctionne plus
    r = client.post(f"/depot/{dossier_alice['jeton']}", files={"fichier": ("x.pdf", PDF)})
    assert r.status_code == 404


def test_lien_invalide_journalise(client, capsys):
    assert client.get("/depot/jeton-invente").status_code == 404
    assert '"evenement": "depot_jeton_invalide"' in capsys.readouterr().out


def test_lien_expire(client, alice, dossier_alice, monkeypatch):
    plus_tard = api.maintenant() + api.DUREE_LIEN + timedelta(minutes=1)
    monkeypatch.setattr(api, "maintenant", lambda: plus_tard)
    assert client.get(f"/depot/{dossier_alice['jeton']}").status_code == 404


def test_fichiers_refuses(client, dossier_alice, capsys):
    url = f"/depot/{dossier_alice['jeton']}"
    html = b"<html><script>alert(1)</script></html>"
    assert client.post(url, files={"fichier": ("cv.pdf", html, "application/pdf")}).status_code == 422
    svg = b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>"
    assert client.post(url, files={"fichier": ("a.png", svg, "image/png")}).status_code == 422
    trop_gros = b"%PDF-" + b"0" * api.TAILLE_MAX
    assert client.post(url, files={"fichier": ("a.pdf", trop_gros)}).status_code == 422
    assert client.post(url, files={"fichier": ("a.pdf", PDF)}, data={"piece": "../x"}).status_code == 422
    assert capsys.readouterr().out.count('"evenement": "fichier_rejete"') == 4


def test_purge_30_jours_apres_decision(client, alice, dossier_alice):
    s = client.app.state.stockage
    client.post(f"/dossiers/{dossier_alice['id']}/decision", json={"decision": "retenu"}, headers=alice)
    jour_29 = api.maintenant() + timedelta(days=29)
    assert purger(s, jour_29) == 0
    assert s.lister_documents(dossier_alice["id"])
    jour_31 = api.maintenant() + timedelta(days=31)
    assert purger(s, jour_31) == 1
    assert s.lister_documents(dossier_alice["id"]) == []
    assert s.lire("dossiers/" + dossier_alice["id"]) is None


def test_dossier_sans_decision_pas_purge(client, dossier_alice):
    s = client.app.state.stockage
    assert purger(s, api.maintenant() + timedelta(days=365)) == 0
