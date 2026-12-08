# crypto.py

from cryptography.hazmat.backends import default_backend as defaultBackend
from cryptography.hazmat.primitives.asymmetric.dh import DHParameters, DHParameterNumbers, DHPublicKey, DHPrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates
from cryptography.hazmat.primitives.serialization import load_pem_public_key, load_pem_private_key
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import Certificate, CertificateBuilder, CertificateSigningRequest as CertSignRequest, CertificateSigningRequestBuilder as CertSignRequestBuilder, load_pem_x509_certificate
from cryptography import x509
from dataclasses import dataclass
from pathlib import Path
import datetime


#───────────────────────────────────────────────────────────────────────────────────────────────
# HELPERS
#───────────────────────────────────────────────────────────────────────────────────────────────

# 
# Writes binary data into a file.
# 
def writeBytes(data: bytes, filename: str):
    
    with open(filename, "wb") as file:
        file.write(data)


# 
# Reads binary data from a file.
# 
def readBytes(filename: str) -> bytes:
    
    with open(filename, "rb") as file:
        return file.read()


#───────────────────────────────────────────────────────────────────────────────────────────────
# ENCRYPTION KEYS (Diffie-Hellman & Symmetric)
#───────────────────────────────────────────────────────────────────────────────────────────────

# 
# Generates Diffie-Hellman parameters for key agreement.
# 
def createParams() -> DHParameters:
    
    int16 = lambda x: int(x,base=16)
    G = 2
    P = int16(
        "FFFFFFFF" "FFFFFFFF" "C90FDAA2" "2168C234"
        "C4C6628B" "80DC1CD1" "29024E08" "8A67CC74"
        "020BBEA6" "3B139B22" "514A0879" "8E3404DD"
        "EF9519B3" "CD3A431B" "302B0A6D" "F25F1437"
        "4FE1356D" "6D51C245" "E485B576" "625E7EC6"
        "F44C42E9" "A637ED6B" "0BFF5CB6" "F406B7ED"
        "EE386BFB" "5A899FA5" "AE9F2411" "7C4B1FE6"
        "49286651" "ECE45B3D" "C2007CB8" "A163BF05"
        "98DA4836" "1C55D39A" "69163FA8" "FD24CF5F"
        "83655D23" "DCA3AD96" "1C62F356" "208552BB"
        "9ED52907" "7096966D" "670C354E" "4ABC9804"
        "F1746C08" "CA18217C" "32905E46" "2E36CE3B"
        "E39E772C" "180E8603" "9B2783A2" "EC07A28F"
        "B5C55DF0" "6F4C52C9" "DE2BCBF6" "95581718"
        "3995497C" "EA956AE5" "15D22618" "98FA0510"
        "15728E5A" "8AACAA68" "FFFFFFFF" "FFFFFFFF"
    )
    
    return DHParameterNumbers(P, G).parameters()


# 
# Creates a symmetric cipher that encrypts/decrypts with the given key.
# 
def createSymCipher(key: bytes) -> Cipher:

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key)

# 
# Creates a symmetric cipher that encrypts/decrypts with the given key.
# 
def createAesGcm(key: bytes) -> AESGCM:
    return AESGCM(key)


# 
# Encrypts with symmetric cipher.
# 
def encrypt(key: bytes, nonce: bytes, ptext: bytes, assocd: bytes = None) -> bytes:
    return AESGCM(key).encrypt(nonce, ptext, assocd)



# 
# Decrypts with symmetric cipher.
# 
def decrypt(key: bytes, nonce: bytes, ctext: bytes, assocd: bytes = None) -> bytes:
    return AESGCM(key).decrypt(nonce, ctext, assocd)


# 
# Serialises a Diffie-Hellman public key.
# 
def encodePk(pk: DHPublicKey) -> bytes:

    return pk.public_bytes(
        encoding = serialization.Encoding.PEM,
        format   = serialization.PublicFormat.SubjectPublicKeyInfo
    )


# 
# Deserialises a Diffie-Hellman public key.
# 
def decodePk(pkBytes: bytes) -> DHPublicKey:
    return load_pem_public_key(
        data = pkBytes
    )


# 
# Creates a key derivation function.
# 
def createKdf(info: bytes = None) -> HKDF:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info
    )

#───────────────────────────────────────────────────────────────────────────────────────────────
# IDENTITY KEYS (RSA)
#───────────────────────────────────────────────────────────────────────────────────────────────

#     
# Generates a secret key to be used for signing.    
#     
def createIdSk(size: int = 2048) -> RSAPrivateKey:
    
    return rsa.generate_private_key(
        public_exponent = 65537,
        key_size =        size,
        backend =         defaultBackend()
    )


# 
# Serialises a secret identity key.
# 
def encodeIdSk(idSk: RSAPrivateKey) -> bytes:
    
    return idSk.private_bytes(
        encoding =             serialization.Encoding.PEM,
        format =               serialization.PrivateFormat.PKCS8,
        encryption_algorithm = serialization.NoEncryption()
    )


#
# Deserialises a secret identity key.
#
def decodeIdSk(idSkBytes: bytes) -> RSAPrivateKey:
    
    return serialization.load_pem_private_key(
        data =     idSkBytes,
        password = None,
        backend =  defaultBackend()
    )


# 
# Serialises a public identity key.
# 
def encodeIdPk(idPk: RSAPublicKey) -> bytes:
    return idPk.public_bytes(
        encoding = serialization.Encoding.PEM,
        format =   serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
# 
# Deserialises a public identity key.
# 
def decodeIdPk(idPkBytes: bytes) -> RSAPublicKey:
    return serialization.load_pem_public_key(
        data = idPkBytes,
        backend = defaultBackend()
    )
    

#
# Writes an identity secret key into a file.
#
def writeIdentitySk(idSk: RSAPrivateKey, filename: str):
    
    writeBytes(encodeIdSk(idSk), filename)

    
#
# Reads an identity secret key from a file.
#     
def readIdentitySk(filename: str) -> RSAPrivateKey:
    
    return decodeIdSk(readBytes(filename))


# 
# Creates a padding instance.
# Used for signing/verifying.
# 
def createPadding() -> padding.PSS:
    return padding.PSS(
        mgf         = padding.MGF1(hashes.SHA256()),
        salt_length = padding.PSS.MAX_LENGTH
    )


# 
# Verifies validity of a data signature against the data itself.
# 
def verifySig(idPk: RSAPublicKey, sig: bytes, data: bytes):
    idPk.verify(
        signature = sig,
        data      = data,
        padding   = createPadding(),
        algorithm = hashes.SHA256()
    )


# 
# Creates a signature of the given data.
# 
def sign(idSk:RSAPrivateKey, data:bytes) -> bytes:
    return idSk.sign(
        data      = data,
        algorithm = hashes.SHA256(),
        padding   = createPadding()
    )


#───────────────────────────────────────────────────────────────────────────────────────────────
# IDENTITY CERTIFICATES (X509)
#───────────────────────────────────────────────────────────────────────────────────────────────

# 
# Creates a generic builder for 1-year valid certificates.
# 
def createCertBuilder(
    subject: x509.Name,
    issuer:  x509.Name,
    idPk:    RSAPublicKey,
    ca:      bool = False,
    ) -> CertificateBuilder:
    
    validFrom  = datetime.datetime.now(datetime.timezone.utc)
    validUntil = validFrom + datetime.timedelta(days=365)   
    
    return (
        CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(idPk)
        .serial_number(x509.random_serial_number())
        .not_valid_before(validFrom)
        .not_valid_after(validUntil)
        .add_extension(
            x509.BasicConstraints(ca = ca, path_length = None),
            critical = True,
        )
    )


# 
# Creates a self-signed certificate valid for 1 year.
# 
def createCaCert(caIdSk: RSAPrivateKey, caName: str = "ca") -> Certificate:

    subject = x509.Name(
        [
            x509.NameAttribute(x509.NameOID.COMMON_NAME, caName),
        ]
    )
    
    builder = createCertBuilder(
        subject = subject,
        issuer  = subject,
        idPk    = caIdSk.public_key(),
        ca      = True, 
    )
    
    return builder.sign(caIdSk, hashes.SHA256(), defaultBackend())


# 
# Creates a regular certificate valid for 1 year.
# 
def createCert(
    subjectCommonName: str,
    subjectIdSk:       RSAPrivateKey,
    issuerIdSk:        RSAPrivateKey,
    issuerCert:        Certificate
    ) -> Certificate:

    subject = x509.Name(
        [
            x509.NameAttribute(x509.NameOID.COMMON_NAME, subjectCommonName),
        ]
    ) 
    
    builder = createCertBuilder(
        subject = subject,
        issuer  = issuerCert.subject,
        idPk    = subjectIdSk.public_key(),
    )
    
    return builder.sign(issuerIdSk, hashes.SHA256(), defaultBackend())


# 
# Serialises a certificate.
# 
def encodeCert(cert: Certificate) -> bytes:

    return cert.public_bytes(
        encoding = serialization.Encoding.PEM
    )


# 
# Deserialises a certificate.
# 
def decodeCert(certBytes: bytes) -> Certificate:

    return load_pem_x509_certificate(
        data = certBytes
    )

   
# 
# Verifies that a certificate is trusted and valid.
# 
def verifyCert(cert: Certificate, issuerCert: Certificate):
    issuerCert.public_key().verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm,
    )


def getCommonName(cert: Certificate) -> str | None:
    
    commonName = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(commonName[0].value) if commonName else None

# 
# Creates a certificate signing request (CSR) for some subject.
# 
def createCsr(subjectIdSk: RSAPrivateKey, subjectCommonName: str) -> CertSignRequest:

    subject = x509.Name(
        [
            x509.NameAttribute(x509.NameOID.COMMON_NAME, subjectCommonName)
        ]
    )
    
    builder = (
        CertSignRequestBuilder()
        .subject_name(subject)
    )    
    
    return builder.sign(subjectIdSk, hashes.SHA256(), defaultBackend())


# 
# Signs a CSR using the CA's identity secret key and returns a new certificate.
# 
def signCsr(csr: CertSignRequest, caIdSk: RSAPrivateKey, caCert: Certificate) -> Certificate:
    
    builder = createCertBuilder(
        csr.subject,
        caCert.subject,
        csr.public_key()
    )
     
    return builder.sign(caIdSk, hashes.SHA256(), defaultBackend())


# 
# Serialises a cert signing request.
# 
def encodeCsr(csr: CertSignRequest) -> bytes:

    return csr.public_bytes(serialization.Encoding.PEM)


# 
# Deserialises a cert signing request.
# 
def decodeCsr(csrBytes: bytes) -> CertSignRequest:
    
    return x509.load_pem_x509_csr(csrBytes, defaultBackend())


@dataclass(slots=True)
class Identity:
    """
        Holds a secret identity key, a certificate and its issuer's certificate.
        
    """

    idSk:       RSAPrivateKey
    cert:       Certificate
    issuerCert: Certificate
    
    @classmethod
    def fromBytes(cls, idSk: bytes, cert: bytes, issuerCert: bytes) -> Identity:
        
        return cls(
            decodeIdSk(idSk),
            decodeCert(cert),
            decodeCert(issuerCert)
        )
    
    @classmethod
    def fromPath(cls, idSk: Path, cert: Path, issuerCert: Path) -> Identity:
        
        return cls.fromBytes(
            idSk.read_bytes(),
            cert.read_bytes(),
            issuerCert.read_bytes()
        )





import os
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives import serialization

# ─────────────────────────────────────────────────────
# RSA ENCRYPTION/DECRYPTION (OAEP W/ SHA-256)
# ─────────────────────────────────────────────────────

# 
# Encrypt with RSA-OAEP (SHA-256).
# 
def asymEncrypt(publicKey: RSAPublicKey, plaintext: bytes) -> bytes:
    
    return publicKey.encrypt(
        plaintext,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


# 
# Decrypt with RSA-OAEP (SHA-256).
# 
def asymDecrypt(privateKey: RSAPrivateKey, ciphertext: bytes) -> bytes:
    
    return privateKey.decrypt(
        ciphertext,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

# ─────────────────────────────────────────────────────
# SYMMETRIC ENCRYPTION WITH NONCE
# ─────────────────────────────────────────────────────

# 
# Encrypt with AES-GCM; returns nonce (12 bytes) + ciphertext + tag.
# 
def symEncrypt(key: bytes, plaintext: bytes, associatedData: bytes = None) -> bytes:
    
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associatedData)
    return nonce + ciphertext

# 
# Decrypt the nonce-prepended AES-GCM output.
# 
def symDecrypt(key: bytes, ciphertext: bytes, associatedData: bytes = None) -> bytes:
    
    if len(ciphertext) < 12:
        raise ValueError("Ciphertext too short")
    
    nonce, ct = ciphertext[:12], ciphertext[12:]
    
    return AESGCM(key).decrypt(nonce, ct, associatedData)


