"""Journal des événements de sécurité.

Chaque événement est une ligne JSON sur la sortie standard et, en production, une trace Application Insights
dont les champs deviennent des customDimensions. Les règles d'alerte (infra/surveillance.tf) filtrent sur
customDimensions.evenement. Aucune donnée personnelle n'est journalisée : ni nom de candidat, ni e-mail en clair,
ni nom de fichier.
"""

import hashlib
import json
import logging
import os
from datetime import UTC, datetime

_logger = logging.getLogger("coffre.securite")
_logger.setLevel(logging.INFO)

# Valeurs acceptées pour le champ "evenement", reprises dans les alertes D1 à D5.
EVENEMENTS = {
    "depot_jeton_invalide",  # D1
    "acces_refuse_dossier",  # D2
    "connexion_echouee",  # D3
    "fichier_rejete",  # D5
    "connexion_reussie",
    "dossier_cree",
    "document_depose",
    "document_lu",
    "decision_prise",
    "dossier_purge",
}


def pseudonyme(valeur: str) -> str:
    """Empreinte courte : permet de corréler des événements sans journaliser la donnée."""
    return hashlib.sha256(valeur.lower().encode()).hexdigest()[:12]


def configurer() -> None:
    connexion = os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING")
    if connexion:
        from azure.monitor.opentelemetry import configure_azure_monitor

        configure_azure_monitor(connection_string=connexion, logger_name="coffre.securite")


def evenement(nom: str, **champs: str | int) -> None:
    if nom not in EVENEMENTS:
        raise ValueError(f"événement inconnu : {nom}")
    donnees = {"evenement": nom, **{k: str(v) for k, v in champs.items()}}
    print(json.dumps({"horodatage": datetime.now(UTC).isoformat(), **donnees}), flush=True)
    _logger.warning(nom, extra=donnees)
