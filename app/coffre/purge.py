"""Suppression des documents 30 jours après la décision.

Lancé chaque nuit par le Container App Job « purge » (infra/main.tf). La règle de cycle de vie du compte de
stockage (180 jours) n'est qu'un filet de sécurité si ce job ne tournait plus.
"""

from datetime import datetime

from . import journal
from .api import creer_stockage, maintenant
from .stockage import Stockage


def purger(s: Stockage, instant: datetime) -> int:
    nombre = 0
    for cle in s.lister("dossiers/"):
        dossier = s.lire(cle)
        if not dossier or not dossier.get("supprimer_apres"):
            continue
        if datetime.fromisoformat(dossier["supprimer_apres"]) > instant:
            continue
        for nom in s.lister_documents(dossier["id"] + "/"):
            s.supprimer_document(nom)
        s.supprimer(cle)
        journal.evenement("dossier_purge", dossier=dossier["id"])
        nombre += 1
    return nombre


if __name__ == "__main__":
    journal.configurer()
    print(f"{purger(creer_stockage(), maintenant())} dossier(s) supprimé(s)")
