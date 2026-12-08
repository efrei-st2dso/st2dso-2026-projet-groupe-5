"""Primitives de sécurité : jetons, mots de passe, type des fichiers déposés.

Aucune clé applicative : les jetons sont aléatoires et seule leur empreinte est stockée.
"""

import base64
import hashlib
import hmac
import secrets

# Paramètres scrypt (RFC 7914), adaptés à un conteneur de 0,5 Go.
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1


def nouveau_jeton() -> str:
    """256 bits d'aléa, utilisables dans une URL."""
    return secrets.token_urlsafe(32)


def empreinte(jeton: str) -> str:
    """Ce qui est stocké à la place du jeton : une fuite du stockage ne donne aucun jeton utilisable."""
    return hashlib.sha256(jeton.encode()).hexdigest()


def hacher_mot_de_passe(mot_de_passe: str) -> str:
    sel = secrets.token_bytes(16)
    h = hashlib.scrypt(mot_de_passe.encode(), salt=sel, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return "scrypt$" + base64.b64encode(sel).decode() + "$" + base64.b64encode(h).decode()


def verifier_mot_de_passe(mot_de_passe: str, stocke: str) -> bool:
    try:
        algo, sel_b64, h_b64 = stocke.split("$")
    except ValueError:
        return False
    if algo != "scrypt":
        return False
    calcule = hashlib.scrypt(
        mot_de_passe.encode(), salt=base64.b64decode(sel_b64), n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P
    )
    return hmac.compare_digest(calcule, base64.b64decode(h_b64))


# Liste blanche par signature binaire (magic bytes), jamais par extension ni par Content-Type déclaré.
_SIGNATURES = (
    (b"%PDF-", "application/pdf", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "image/png", "png"),
    (b"\xff\xd8\xff", "image/jpeg", "jpg"),
)


def type_fichier(contenu: bytes) -> tuple[str, str] | None:
    """Renvoie (type MIME, extension) si le fichier est accepté, sinon None."""
    for signature, mime, ext in _SIGNATURES:
        if contenu.startswith(signature):
            return mime, ext
    return None
