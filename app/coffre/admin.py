"""Gestion des comptes agents, sans que personne d'autre que l'agent connaisse son mot de passe.

1. L'agent calcule l'empreinte de son mot de passe sur son poste :
       python -m coffre.admin empreinte
2. Il transmet seulement l'empreinte. Le workflow « agent » (approbation production requise) lance le
   Container App Job « admin » avec :
       ADMIN_COMMANDE=creer-agent ADMIN_EMAIL=<email> ADMIN_EMPREINTE=<empreinte> python -m coffre.admin
"""

import getpass
import os
import sys
import uuid

from .api import creer_stockage
from .journal import pseudonyme
from .securite import hacher_mot_de_passe


def main(args: list[str]) -> int:
    if args[:1] == ["empreinte"]:
        mdp = getpass.getpass("Mot de passe (12 caractères minimum) : ")
        if len(mdp) < 12 or mdp != getpass.getpass("Confirmation : "):
            print("Mot de passe trop court ou confirmation différente", file=sys.stderr)
            return 1
        print(hacher_mot_de_passe(mdp))
        return 0
    if len(args) == 3 and args[0] == "creer-agent":
        email, empreinte = args[1], args[2]
        if not empreinte.startswith("scrypt$") or "@" not in email:
            print("Arguments invalides", file=sys.stderr)
            return 1
        s = creer_stockage()
        cle = "agents/" + pseudonyme(email)
        existant = s.lire(cle)
        s.ecrire(cle, {"id": existant["id"] if existant else str(uuid.uuid4()), "email": email, "mot_de_passe": empreinte})
        print(f"Agent {pseudonyme(email)} {'mis à jour' if existant else 'créé'}")
        return 0
    print(__doc__, file=sys.stderr)
    return 1


def arguments() -> list[str]:
    # Le workflow « agent » passe les valeurs en variables d'environnement du job, pas en ligne de commande.
    if len(sys.argv) > 1:
        return sys.argv[1:]
    return [os.environ.get(k, "") for k in ("ADMIN_COMMANDE", "ADMIN_EMAIL", "ADMIN_EMPREINTE")]


if __name__ == "__main__":
    sys.exit(main(arguments()))
