"""Contrôle C03 : matrice d'autorisation.

Chaque route qui prend un dossier_id est appelée par le propriétaire, par un autre agent, sans
authentification et avec un jeton de dépôt utilisé comme jeton de session. test_matrice_couvre_toutes_les_routes
échoue si une nouvelle route /dossiers/{dossier_id}... est ajoutée sans être ajoutée ici.
"""

import pytest

from coffre import api

ROUTES = {
    ("GET", "/dossiers/{dossier_id}"): lambda d: (f"/dossiers/{d['id']}", None),
    ("GET", "/dossiers/{dossier_id}/documents/{document}"): lambda d: (f"/dossiers/{d['id']}/documents/{d['document']}", None),
    ("POST", "/dossiers/{dossier_id}/decision"): lambda d: (f"/dossiers/{d['id']}/decision", {"decision": "retenu"}),
}


def test_matrice_couvre_toutes_les_routes():
    routes = {
        (methode, r.path)
        for r in api.app.routes
        if "{dossier_id}" in getattr(r, "path", "")
        for methode in r.methods
    }
    assert routes == set(ROUTES), "Route dossier sans test d'autorisation"


def _appel(client, cle, dossier, entetes):
    url, corps = ROUTES[cle](dossier)
    return client.request(cle[0], url, json=corps, headers=entetes or {})


@pytest.mark.parametrize("cle", list(ROUTES))
def test_proprietaire_autorise(client, alice, dossier_alice, cle):
    assert _appel(client, cle, dossier_alice, alice).status_code == 200


@pytest.mark.parametrize("cle", list(ROUTES))
def test_autre_agent_refuse_et_journalise(client, bob, dossier_alice, cle, capsys):
    r = _appel(client, cle, dossier_alice, bob)
    assert r.status_code == 404  # même réponse qu'un dossier inexistant : pas d'énumération
    assert '"evenement": "acces_refuse_dossier"' in capsys.readouterr().out


@pytest.mark.parametrize("cle", list(ROUTES))
def test_sans_authentification(client, dossier_alice, cle):
    assert _appel(client, cle, dossier_alice, None).status_code == 401


@pytest.mark.parametrize("cle", list(ROUTES))
def test_jeton_de_depot_ne_donne_pas_acces(client, dossier_alice, cle):
    entetes = {"Authorization": f"Bearer {dossier_alice['jeton']}"}
    assert _appel(client, cle, dossier_alice, entetes).status_code == 401


def test_liste_ne_montre_que_ses_dossiers(client, alice, bob, dossier_alice):
    assert [d["id"] for d in client.get("/dossiers", headers=alice).json()] == [dossier_alice["id"]]
    assert client.get("/dossiers", headers=bob).json() == []


def test_identifiant_de_dossier_malforme(client, alice):
    assert client.get("/dossiers/../agents", headers=alice).status_code == 404
    assert client.get("/dossiers/pas-un-uuid", headers=alice).status_code == 404
