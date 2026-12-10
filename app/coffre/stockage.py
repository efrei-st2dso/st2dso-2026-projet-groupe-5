"""Stockage : métadonnées en JSON et documents, dans deux conteneurs Blob.

Pourquoi tout dans Blob Storage : l'identité de déploiement ne peut attribuer à l'application que des rôles
Blob et Key Vault (voir AZURE.md). Le service s'authentifie par son identité managée, sans clé de compte.
`Memoire` sert aux tests et au développement local.
"""

import json
from abc import ABC, abstractmethod


class Stockage(ABC):
    @abstractmethod
    def lire(self, cle: str) -> dict | None: ...

    @abstractmethod
    def ecrire(self, cle: str, valeur: dict) -> None: ...

    @abstractmethod
    def supprimer(self, cle: str) -> None: ...

    @abstractmethod
    def lister(self, prefixe: str) -> list[str]: ...

    @abstractmethod
    def ecrire_document(self, nom: str, contenu: bytes, mime: str) -> None: ...

    @abstractmethod
    def lire_document(self, nom: str) -> tuple[bytes, str] | None: ...

    @abstractmethod
    def lister_documents(self, prefixe: str) -> list[str]: ...

    @abstractmethod
    def supprimer_document(self, nom: str) -> None: ...


class Memoire(Stockage):
    def __init__(self) -> None:
        self.meta: dict[str, dict] = {}
        self.docs: dict[str, tuple[bytes, str]] = {}

    def lire(self, cle):
        v = self.meta.get(cle)
        return json.loads(json.dumps(v)) if v is not None else None

    def ecrire(self, cle, valeur):
        self.meta[cle] = json.loads(json.dumps(valeur))

    def supprimer(self, cle):
        self.meta.pop(cle, None)

    def lister(self, prefixe):
        return sorted(k for k in self.meta if k.startswith(prefixe))

    def ecrire_document(self, nom, contenu, mime):
        self.docs[nom] = (contenu, mime)

    def lire_document(self, nom):
        return self.docs.get(nom)

    def lister_documents(self, prefixe):
        return sorted(k for k in self.docs if k.startswith(prefixe))

    def supprimer_document(self, nom):
        self.docs.pop(nom, None)


class AzureBlob(Stockage):
    def __init__(self, url_compte: str) -> None:
        from azure.identity import ManagedIdentityCredential
        from azure.storage.blob import BlobServiceClient

        service = BlobServiceClient(account_url=url_compte, credential=ManagedIdentityCredential())
        self._meta = service.get_container_client("meta")
        self._docs = service.get_container_client("documents")

    def lire(self, cle):
        from azure.core.exceptions import ResourceNotFoundError

        try:
            return json.loads(self._meta.download_blob(cle + ".json").readall())
        except ResourceNotFoundError:
            return None

    def ecrire(self, cle, valeur):
        from azure.storage.blob import ContentSettings

        self._meta.upload_blob(
            cle + ".json",
            json.dumps(valeur).encode(),
            overwrite=True,
            content_settings=ContentSettings(content_type="application/json"),
        )

    def supprimer(self, cle):
        self._meta.delete_blob(cle + ".json", delete_snapshots="include")

    def lister(self, prefixe):
        return sorted(b.name.removesuffix(".json") for b in self._meta.list_blobs(name_starts_with=prefixe))

    def ecrire_document(self, nom, contenu, mime):
        from azure.storage.blob import ContentSettings

        self._docs.upload_blob(
            nom,
            contenu,
            overwrite=False,
            content_settings=ContentSettings(content_type=mime, content_disposition="attachment"),
        )

    def lire_document(self, nom):
        from azure.core.exceptions import ResourceNotFoundError

        try:
            telechargement = self._docs.download_blob(nom)
        except ResourceNotFoundError:
            return None
        return telechargement.readall(), telechargement.properties.content_settings.content_type

    def lister_documents(self, prefixe):
        return sorted(b.name for b in self._docs.list_blobs(name_starts_with=prefixe))

    def supprimer_document(self, nom):
        self._docs.delete_blob(nom, delete_snapshots="include")
