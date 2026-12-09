"""API du coffre.

Règle métier centrale : seul l'agent en charge d'un dossier peut en lire les documents.
Toute route /dossiers/{dossier_id}... passe par verifier_proprietaire() (contrôlé par .semgrep/coffre.yml).
"""

import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from . import journal
from .securite import (
    empreinte,
    hacher_mot_de_passe,
    nouveau_jeton,
    type_fichier,
    verifier_mot_de_passe,
)
from .stockage import AzureBlob, Memoire, Stockage

DUREE_SESSION = timedelta(hours=8)
DUREE_LIEN = timedelta(days=7)
CONSERVATION_APRES_DECISION = timedelta(days=30)
TAILLE_MAX = 10 * 1024 * 1024
DOCUMENTS_MAX = 15
PIECES = ("identite", "revenus", "domicile", "autre")

_HASH_LEURRE = hacher_mot_de_passe(nouveau_jeton())


def maintenant() -> datetime:
    return datetime.now(UTC)


def creer_stockage() -> Stockage:
    if os.environ.get("STOCKAGE", "memoire") == "azure":
        return AzureBlob(os.environ["STORAGE_ACCOUNT_URL"])
    return Memoire()


journal.configurer()
app = FastAPI(title="Coffre Portelune", docs_url="/docs", redoc_url=None)
app.state.stockage = creer_stockage()


def stockage(request: Request) -> Stockage:
    return request.app.state.stockage


def ip(request: Request) -> str:
    # Derrière l'ingress Container Apps, l'IP du client est dans X-Forwarded-For.
    transmis = request.headers.get("x-forwarded-for", "")
    return transmis.split(",")[0].strip() or (request.client.host if request.client else "inconnue")


@app.middleware("http")
async def entetes_securite(request: Request, call_next):
    reponse = await call_next(request)
    reponse.headers["X-Content-Type-Options"] = "nosniff"
    reponse.headers["Cache-Control"] = "no-store"
    reponse.headers["Referrer-Policy"] = "no-referrer"
    reponse.headers["X-Frame-Options"] = "DENY"
    if not request.url.path.startswith("/docs") and request.url.path != "/openapi.json":
        reponse.headers["Content-Security-Policy"] = "default-src 'none'; form-action 'self'; frame-ancestors 'none'"
    return reponse


# --- Authentification des agents ------------------------------------------------------------------


class Connexion(BaseModel):
    email: str = Field(max_length=200)
    mot_de_passe: str = Field(max_length=200)


@app.post("/auth/connexion")
def connexion(corps: Connexion, request: Request, s: Stockage = Depends(stockage)):
    agent = s.lire("agents/" + journal.pseudonyme(corps.email))
    # Même coût de calcul si l'agent n'existe pas : pas d'énumération des comptes par le temps de réponse.
    valide = verifier_mot_de_passe(corps.mot_de_passe, agent["mot_de_passe"] if agent else _HASH_LEURRE)
    if not (agent and valide):
        journal.evenement("connexion_echouee", ip=ip(request), compte=journal.pseudonyme(corps.email))
        raise HTTPException(401, "Identifiants invalides")
    jeton = nouveau_jeton()
    s.ecrire(
        "sessions/" + empreinte(jeton),
        {"agent_id": agent["id"], "expire": (maintenant() + DUREE_SESSION).isoformat()},
    )
    journal.evenement("connexion_reussie", agent=agent["id"], ip=ip(request))
    return {"jeton": jeton, "expire_dans_secondes": int(DUREE_SESSION.total_seconds())}


_bearer = HTTPBearer(auto_error=False)


def agent_courant(
    identifiants: HTTPAuthorizationCredentials | None = Depends(_bearer), s: Stockage = Depends(stockage)
) -> str:
    if identifiants is None:
        raise HTTPException(401, "Authentification requise")
    session = s.lire("sessions/" + empreinte(identifiants.credentials))
    if not session or datetime.fromisoformat(session["expire"]) < maintenant():
        raise HTTPException(401, "Session invalide ou expirée")
    return session["agent_id"]


def verifier_proprietaire(dossier_id: str, agent_id: str, request: Request, s: Stockage) -> dict:
    """Renvoie le dossier si l'agent en est chargé. Sinon 404, identique à un dossier inexistant."""
    dossier = s.lire("dossiers/" + dossier_id) if _uuid_valide(dossier_id) else None
    if dossier is None:
        raise HTTPException(404, "Dossier introuvable")
    if dossier["agent_id"] != agent_id:
        journal.evenement("acces_refuse_dossier", agent=agent_id, dossier=dossier_id, ip=ip(request))
        raise HTTPException(404, "Dossier introuvable")
    return dossier


def _uuid_valide(valeur: str) -> bool:
    try:
        return str(uuid.UUID(valeur)) == valeur
    except ValueError:
        return False


# --- Dossiers (agent) -----------------------------------------------------------------------------


class NouveauDossier(BaseModel):
    reference_candidat: str = Field(min_length=1, max_length=80, description="Référence interne, pas de nom")


class Decision(BaseModel):
    decision: Literal["retenu", "non_retenu"]


def _vue(dossier: dict) -> dict:
    return {k: dossier[k] for k in ("id", "reference_candidat", "statut", "cree_le", "decision_le", "supprimer_apres")}


@app.post("/dossiers", status_code=201)
def creer_dossier(
    corps: NouveauDossier, request: Request, agent_id: str = Depends(agent_courant), s: Stockage = Depends(stockage)
):
    dossier_id = str(uuid.uuid4())
    jeton = nouveau_jeton()
    s.ecrire(
        "dossiers/" + dossier_id,
        {
            "id": dossier_id,
            "agent_id": agent_id,
            "reference_candidat": corps.reference_candidat,
            "statut": "ouvert",
            "cree_le": maintenant().isoformat(),
            "decision_le": None,
            "supprimer_apres": None,
            "lien": empreinte(jeton),
        },
    )
    s.ecrire(
        "liens/" + empreinte(jeton),
        {"dossier_id": dossier_id, "expire": (maintenant() + DUREE_LIEN).isoformat()},
    )
    journal.evenement("dossier_cree", agent=agent_id, dossier=dossier_id)
    # Le jeton n'est renvoyé qu'ici : seule son empreinte est stockée.
    return {"id": dossier_id, "lien_depot": f"{request.base_url}depot/{jeton}"}


@app.get("/dossiers")
def mes_dossiers(agent_id: str = Depends(agent_courant), s: Stockage = Depends(stockage)):
    dossiers = (s.lire(cle) for cle in s.lister("dossiers/"))
    return [_vue(d) for d in dossiers if d and d["agent_id"] == agent_id]


@app.get("/dossiers/{dossier_id}")
def voir_dossier(
    dossier_id: str, request: Request, agent_id: str = Depends(agent_courant), s: Stockage = Depends(stockage)
):
    dossier = verifier_proprietaire(dossier_id, agent_id, request, s)
    documents = [nom.split("/", 1)[1] for nom in s.lister_documents(dossier_id + "/")]
    return {**_vue(dossier), "documents": documents}


@app.get("/dossiers/{dossier_id}/documents/{document}")
def lire_document(
    dossier_id: str,
    document: str,
    request: Request,
    agent_id: str = Depends(agent_courant),
    s: Stockage = Depends(stockage),
):
    verifier_proprietaire(dossier_id, agent_id, request, s)
    resultat = s.lire_document(f"{dossier_id}/{document}") if "/" not in document else None
    if resultat is None:
        raise HTTPException(404, "Document introuvable")
    contenu, mime = resultat
    journal.evenement("document_lu", agent=agent_id, dossier=dossier_id)
    return Response(
        content=contenu, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{document}"'}
    )


@app.get("/dossiers/{dossier_id}/export")
def exporter_dossier(dossier_id: str, agent_id: str = Depends(agent_courant), s: Stockage = Depends(stockage)):
    """Export du dossier pour le service juridique."""
    dossier = s.lire("dossiers/" + dossier_id)
    if dossier is None:
        raise HTTPException(404, "Dossier introuvable")
    return {**_vue(dossier), "documents": s.lister_documents(dossier_id + "/")}


@app.post("/dossiers/{dossier_id}/decision")
def decider(
    dossier_id: str,
    corps: Decision,
    request: Request,
    agent_id: str = Depends(agent_courant),
    s: Stockage = Depends(stockage),
):
    dossier = verifier_proprietaire(dossier_id, agent_id, request, s)
    if dossier["statut"] != "ouvert":
        raise HTTPException(409, "Décision déjà prise")
    instant = maintenant()
    dossier.update(
        statut=corps.decision,
        decision_le=instant.isoformat(),
        supprimer_apres=(instant + CONSERVATION_APRES_DECISION).isoformat(),
    )
    s.ecrire("dossiers/" + dossier_id, dossier)
    s.supprimer("liens/" + dossier["lien"])  # plus aucun dépôt possible après la décision
    journal.evenement("decision_prise", agent=agent_id, dossier=dossier_id)
    return _vue(dossier)


# --- Dépôt (candidat, sans compte) ----------------------------------------------------------------


def _lien_valide(jeton: str, request: Request, s: Stockage) -> dict:
    lien = s.lire("liens/" + empreinte(jeton))
    if not lien or datetime.fromisoformat(lien["expire"]) < maintenant():
        journal.evenement("depot_jeton_invalide", ip=ip(request))
        raise HTTPException(404, "Lien invalide ou expiré")
    return lien


_FORMULAIRE = """<!doctype html><html lang="fr"><meta charset="utf-8"><title>Dépôt de pièces</title>
<h1>Déposer une pièce justificative</h1>
<p>Formats acceptés : PDF, PNG, JPEG, 10 Mo maximum. Ce lien permet seulement de déposer.</p>
<form method="post" enctype="multipart/form-data">
<select name="piece"><option value="identite">Pièce d'identité</option><option value="revenus">Justificatif de revenus</option>
<option value="domicile">Justificatif de domicile</option><option value="autre">Autre</option></select>
<input type="file" name="fichier" required> <button>Envoyer</button></form></html>"""


@app.get("/depot/{jeton}", response_class=HTMLResponse)
def page_depot(jeton: str, request: Request, s: Stockage = Depends(stockage)):
    _lien_valide(jeton, request, s)
    return _FORMULAIRE


@app.post("/depot/{jeton}", status_code=201)
async def deposer(
    jeton: str,
    request: Request,
    fichier: UploadFile = File(...),
    piece: str = Form("autre"),
    s: Stockage = Depends(stockage),
):
    lien = _lien_valide(jeton, request, s)
    dossier_id = lien["dossier_id"]
    contenu = await fichier.read(TAILLE_MAX + 1)
    reconnu = type_fichier(contenu)
    motif = None
    if len(contenu) > TAILLE_MAX:
        motif = "taille"
    elif reconnu is None:
        motif = "type"
    elif piece not in PIECES:
        motif = "piece"
    elif len(s.lister_documents(dossier_id + "/")) >= DOCUMENTS_MAX:
        motif = "nombre"
    if motif:
        journal.evenement("fichier_rejete", dossier=dossier_id, motif=motif, ip=ip(request))
        raise HTTPException(422, "Fichier refusé")
    mime, ext = reconnu
    nom = f"{piece}-{uuid.uuid4().hex[:8]}.{ext}"
    s.ecrire_document(f"{dossier_id}/{nom}", contenu, mime)
    journal.evenement("document_depose", dossier=dossier_id)
    return {"recu": nom}


@app.get("/health")
def sante():
    return {"status": "ok", "version": os.environ.get("VERSION", "dev")}
