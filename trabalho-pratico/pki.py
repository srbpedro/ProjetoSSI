# pki.py

from pathlib import Path
from typing import Callable
from crypto import (
    RSAPrivateKey, Certificate, Identity,
    createIdSk, createCaCert, createCert,
    encodeIdSk, decodeIdSk, encodeCert, decodeCert,
    readIdentitySk,
)


CA_NAME      = "ca"
SERVER_NAME  = "server"

PATH_PKI_DIR = Path(__file__).parent / Path(".alarmPki")
PATH_PKI_DIR.mkdir(exist_ok=True)


def pathIdSk(name: str) -> Path:
    return PATH_PKI_DIR / f"{name}_idsk.pem"


def pathCert(name: str) -> Path:
    return PATH_PKI_DIR / f"{name}_cert.pem"


def storeIdentity(identity: Identity, name: str) -> None:
    pathIdSk(name).write_bytes(encodeIdSk(identity.idSk))
    pathCert(name).write_bytes(encodeCert(identity.cert))


def loadIdentity(name: str) -> Identity:
    """
    Load an existing identity (secret key + certificate) and the CA's issuer
    certificate from the security directory.
    """
    idSkPath = pathIdSk(name)
    certPath = pathCert(name)
    caCertPath = pathCert(CA_NAME)

    if not idSkPath.exists() or not certPath.exists():
        raise FileNotFoundError(f"Identity for '{name}' not found.")
    if not caCertPath.exists():
        raise FileNotFoundError("CA certificate not found – run the server first.")

    return Identity(
        idSk       = decodeIdSk(idSkPath.read_bytes()),
        cert       = decodeCert(certPath.read_bytes()),
        issuerCert = decodeCert(caCertPath.read_bytes())
    )


def setupCa(name: str = CA_NAME) -> Identity:
    """
    Create a self-signed CA identity and persist it.
    """
    idSk = createIdSk()
    cert = createCaCert(idSk, name)
    identity = Identity(idSk, cert, cert)
    storeIdentity(identity, name)
    return identity


def setupIdentity(name: str, issuerName: str) -> Identity:
    """
    Create an identity signed by an existing issuer.
    The issuer's secret key and certificate must already exist.
    """
    issuerIdSk = readIdentitySk(str(pathIdSk(issuerName)))
    issuerCert = decodeCert(pathCert(issuerName).read_bytes())

    idSk = createIdSk()
    cert = createCert(name, idSk, issuerIdSk, issuerCert)
    identity = Identity(idSk=idSk, cert=cert, issuerCert=issuerCert)
    storeIdentity(identity, name)
    return identity


def promptIdentity(logInfoFn: Callable[[str], None], logErrFn: Callable[[str], None]) -> Identity:
    """
    Prompts the user for a name so the respective identity can be built
    out of the persisted data.
    """
    
    identity: Identity = None

    try:
        name     = input("Name >> ")
        idSkPath = pathIdSk(name)
        certPath = pathCert(name)

        if idSkPath.exists() and certPath.exists():
            identity = loadIdentity(name)
        
        else:
            logInfoFn(f"No identity associated with '{name}'.")
            shouldCreate = input("Create new? [y/N] >> ")
            
            if shouldCreate.lower().strip() != "y":
                return None
            
            identity = setupIdentity(name, CA_NAME)
            
    except FileNotFoundError as e:
        logErrFn(e)
        return None
        
    except (KeyboardInterrupt, EOFError):
        return None
    
    return identity


def setupInfrastructure(caName: str = CA_NAME, serverName: str = SERVER_NAME):
    """
    Ensure CA and server identities exist. Call this once at server startup.
    Client identities are created on demand via createIdentity().
    """
    if not pathIdSk(caName).exists() or not pathCert(caName).exists():
        setupCa(caName)
    if not pathIdSk(serverName).exists() or not pathCert(serverName).exists():
        setupIdentity(serverName, caName)


def nukeInfrastructure():
    """
    Delete all files inside the security directory.
    """
    if not PATH_PKI_DIR.exists():
        return
    for item in PATH_PKI_DIR.iterdir():
        if item.is_file():
            item.unlink()