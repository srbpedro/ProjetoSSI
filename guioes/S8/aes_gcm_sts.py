#####################################################################################
## Secret Key Generation + Certificate Creation ##
#####################################################################################

# to be pasted in a terminal
bashScript = """
set -e

#
# Create dirs for keys and certs
#
setup_directories() {
    mkdir -p keys certs
}

#
# Generate RSA secret keys.
#
generate_rsa_keys() {
    openssl genrsa -out keys/ca.key 2048
    openssl genrsa -out keys/alice.key 2048
    openssl genrsa -out keys/bob.key 2048
}

#
# Create CA's certificate (self-signed)
#
create_ca_cert() {
    openssl req -x509 -new -nodes \
        -key keys/ca.key          \
        -sha256                   \
        -days 365                 \
        -out certs/ca.crt         \
        -subj "/CN=ca"
}

#
# Create a user's certificate (signed by CA's secret key)
#
create_user_cert() {
    local user=$1
    
    # create signing request with user's key (into .csr file)
    openssl req -new              \
        -key keys/${user}.key     \
        -out certs/${user}.csr    \
        -subj "/CN=${user}"
    
    # sign it with CA's secret key (into .crt file)
    openssl x509 -req             \
        -in certs/${user}.csr     \
        -CA certs/ca.crt          \
            -CAkey keys/ca.key    \
            -CAcreateserial       \
        -out certs/${user}.crt    \
        -days 365                 \
        -sha256
}

#
# Execute everything
#
setup_directories
generate_rsa_keys
create_ca_cert
create_user_cert alice
create_user_cert bob

#
# Clean up CSR files
#
rm -f certs/*.csr
"""


#####################################################################################
## Authenticated Encryption ##
#####################################################################################
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from os import urandom

KEY_BYTESIZE   = 256 // 8
NONCE_BYTESIZE = 128 // 8

def enc(data:bytes, key:bytes, associated:bytes=b'') -> bytes:
    
    # GCM combines encryption and authentication in one operation
    # a tag is automatically appended to the ciphertext
    
    nonce   = urandom(NONCE_BYTESIZE)
    encData = AESGCM(key).encrypt(nonce, data, associated)
    
    return nonce + encData 

def dec(packet:bytes, key:bytes, associated:bytes=b'') -> bytes:
    
    nonce   = packet[:NONCE_BYTESIZE]
    encData = packet[NONCE_BYTESIZE:]

    try:
        data = AESGCM(key).decrypt(nonce, encData, associated)
        return data
    except Exception as e:
        print(f"Authenticaed decryption fail: {e}")
        raise

#####################################################################################
## Account Management ##
#####################################################################################
from cryptography.hazmat.primitives.kdf import KeyDerivationFunction

class PwdEncryption:
    SALT_BYTESIZE = 128 // 8
    HASH_BYTESIZE = 256 // 8
    
    @classmethod
    def _KDF(cls, salt:bytes=None) -> KeyDerivationFunction:
        from cryptography.hazmat.primitives.hashes     import SHA256
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        return PBKDF2HMAC(
            algorithm=SHA256(),
            length=cls.HASH_BYTESIZE,
            salt=salt,
            iterations=100000,
            )
    
    @classmethod
    def derive(cls, material:str, salt:bytes=None) -> bytes:
        return cls._KDF(salt).derive(material)    

    @classmethod
    def verify(cls, hashKnown:bytes, material:str, salt:bytes, ) -> bool:
        return cls._KDF(salt).derive(material) == hashKnown
    
#####################################################################################
## Authenticated Key Exchange ##
#####################################################################################
from cryptography.hazmat.primitives.asymmetric.dh import (
    DHParameters, DHParameterNumbers,
    DHPrivateKey, DHPublicKey,
    )
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateKey, RSAPublicKey
    )
from cryptography.x509 import Certificate
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from typing import Tuple

def pair(x:bytes, y:bytes) -> bytes:
    return len(x).to_bytes(2, "little") + x + y

def unpair(pair:bytes) -> Tuple[bytes, bytes]:
    lenx = int.from_bytes(pair[:2], "little")
    return pair[2:lenx+2], pair[lenx+2:]   

int16 = lambda x: int(x,base=16)

g = 2
p = int16(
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

parameters:DHParameters = DHParameterNumbers(p, g).parameters()

# Public key serialisation

def serialPk(pk:DHPublicKey) -> bytes:
    """Serialise a public key."""
    return pk.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

def dserialPk(pk_bytes:bytes) -> DHPublicKey:
    """Deserialise a public key."""
    return serialization.load_pem_public_key(pk_bytes)

# Certificate serialisation

def serialCert(cert:Certificate) -> bytes:
    """Serialise a certificate."""
    return cert.public_bytes(serialization.Encoding.PEM)

def dserialCert(cert_bytes:bytes) -> Certificate:
    """Serialise a certificate."""
    return x509.load_pem_x509_certificate(cert_bytes, default_backend())

# Certificate loading

def loadCert(filename:str) -> Certificate:
    """Load user's X.509 certificate."""
    with open(f"certs/{filename}.crt", "rb") as f:
        return dserialCert(f.read())

# RSA Key loading

def loadRsaSk(filename:str) -> RSAPrivateKey:
    """Load RSA secret key for a user"""
    with open(f"keys/{filename}.key", "rb") as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
            )

# Data Signing

def sign(sk:RSAPrivateKey, data:bytes) -> bytes:
    """Sign data using RSA-PSS"""
    return sk.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        SHA256()
    )

def verify(pk:RSAPublicKey, signature:bytes, data:bytes) -> bool:
    """Verify RSA-PSS signature"""
    try:
        pk.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            SHA256()
        )
        return True
    except Exception:
        return False

def checkCert(cert:Certificate, caCert:Certificate=None) -> bool:
    """
    Check if certificate is self-signed or
    CA-signed if one passed as second argument.
    """
    try:
        c = (caCert if caCert is not None else cert)
        c.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
            )
        return True
    
    except Exception:
        return False

# Station-to-station

class STSHandshake:

    # Station-to-Station...
    #   1. A → B : gx
    #   2. B → A : gy, sigB(gy, gx), certB
    #   3. A → B : sigA(gx, gy), certA
    #   4. A & B : K = g(x*y)

    # Legend:
    # gx - Alice's DH public key, generated from its DH secret key x.
    # gy - Same but Bob's.
    # sigB(gy,gx) - Bob's signature over the tuple using its private RSA key.
    # certB       - Bob's certificate to prove authenticity of gy  

    def alice(conn) -> bytes:
        aliceIdSk: RSAPrivateKey = loadRsaSk("alice")
        aliceCert: Certificate   = loadCert("alice")
        caCert:    Certificate   = loadCert("ca")

        # check CA's certificate
        if not checkCert(caCert):
            raise Exception("CA's certificate check failed.")

        # generate DH keys
        aliceSk :DHPrivateKey = parameters.generate_private_key()
        alicePk :DHPublicKey  = aliceSk.public_key()
        
        # STEP I: Alice sends its DH public key
        packetI :bytes = serialPk(alicePk)
        conn.send(packetI)
        
        # STEP II: Bob sends its Tuple(gy, Tuple(sigB(gy,gx), certB))
        packetII :bytes = conn.recv()
        (e0,e12)        = unpair(packetII)
        (e1,e2)         = unpair(e12)

        bobPk     :DHPublicKey = dserialPk(e0)
        bobSig_ba :bytes       = e1
        bobCert   :Certificate = dserialCert(e2)

        # check Bob's certificate
        if not checkCert(bobCert, caCert):
            raise Exception("Bob's certificate check failed.")
        
        # verify Bob's signature over the (gy,gx) it signed
        ba       :bytes       = pair(serialPk(bobPk), serialPk(alicePk))
        bobIdPk :RSAPublicKey = bobCert.public_key()
        
        if not verify(bobIdPk, bobSig_ba, ba):
            raise Exception("Bob's signature verification failed.")
        
        # STEP III: Alice sends its Tuple(sigA(gx, gy), certA)
        ab          :bytes = pair(serialPk(alicePk), serialPk(bobPk))
        aliceSig_ab :bytes = sign(aliceIdSk, ab)

        packetIII :bytes = pair(aliceSig_ab, serialCert(aliceCert))
        conn.send(packetIII)
        
        # Step IV: Compute shared secret
        return aliceSk.exchange(bobPk)
    
    def bob(conn) -> bytes:
        bobIdSk: RSAPrivateKey = loadRsaSk("bob")
        bobCert: Certificate   = loadCert("bob")
        caCert:  Certificate   = loadCert("ca")
        
        if not checkCert(caCert):
            raise Exception("CA's certificate check failed.")

        # generate DH keys
        bobSk :DHPrivateKey = parameters.generate_private_key()
        bobPk :DHPublicKey  = bobSk.public_key()
        
        # STEP I: Alice sends its DH public key 
        packetI :bytes       = conn.recv() 
        alicePk :DHPublicKey = dserialPk(packetI)

        # STEP II: Bob sends its tuple
        # Tuple(gy, Tuple(sigB(gy,gx), certB))
        ba        :bytes = pair(serialPk(bobPk), serialPk(alicePk))
        bobSig_ba :bytes = sign(bobIdSk, ba)
        
        packetII :bytes = pair(
            serialPk(bobPk),
            pair(bobSig_ba, serialCert(bobCert))
            )
        conn.send(packetII)

        # STEP III: Alice sends its tuple
        # Tuple(sigA(gx, gy), certA)
        packetIII :bytes = conn.recv()
        (e0,e1)         = unpair(packetIII)

        aliceSig_ab :bytes       = e0
        aliceCert   :Certificate = dserialCert(e1)

        # check Alice's certificate
        if not checkCert(aliceCert, caCert):
            raise Exception("Alice's certificate check failed.")

        # verify Alice's signature over the (gx,gy) it signed
        abPk      :bytes        = pair(serialPk(alicePk), serialPk(bobPk))
        aliceIdPk :RSAPublicKey = aliceCert.public_key() 
        if not verify(aliceIdPk, aliceSig_ab, abPk):
            raise Exception("Alice's signature verification failed.")

        # STEP IV: Compute shared secret
        return bobSk.exchange(alicePk)

# Diffie-Hellman

def handshakeDh(conn) -> bytes:
    """Generates private+public keys and returns shared secret"""

    # Generate my keys
    thisSk :DHPrivateKey = parameters.generate_private_key()
    thisPk :DHPublicKey  = thisSk.public_key()

    # Send my public key
    conn.send(serialPk(thisPk))
    
    # Fetch peer's public key
    peerPk :DHPublicKey = dserialPk(conn.recv())
    
    # Compute shared secret
    return thisSk.exchange(peerPk)

#####################################################################################
## Key Derivation ##
#####################################################################################
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes   import SHA256

class SessionKeys:
    """Derive multiple keys from a single shared secret"""

    def __init__(self, sharedSecret:bytes):
        # Uses HKDF with info parameter to derive different keys
        self.sharedSecret = sharedSecret
        self.msgCount     = 0
    
    def deriveNextKey(self) -> bytes:
        """Derive a unique key for each message"""
        # Different info for each message ensures unique keys

        self.msgCount += 1
        
        return HKDF(
            algorithm=SHA256(),
            length=32,
            salt=None,
            info=f"message_{self.msgCount}".encode(),
        ).derive(self.sharedSecret)

#####################################################################################
## Script IO ##
#####################################################################################
from multiprocessing import Process, Pipe

# Diffie-Hellman...
#   1. A → B : gx
#   2. B → A : gy
#   3. A & B : K = g(x*y)
#
# Station-to-Station...
#   1. A → B : gx
#   2. B → A : gy, sigB(gy, gx), certB
#   3. A → B : sigA(gx, gy), certA
#   4. A & B : K = g(x*y)
# 

ITALIC, RESET = "\x1B[3m", "\x1B[0m"

keyFormatted = lambda keyBytes: \
    f"{ITALIC}{keyBytes.hex()[:16]}...{RESET}"



class SimpleProcess():
    
    @staticmethod
    def alice(conn):
        sharedSecret = STSHandshake.alice(conn)
        session      = SessionKeys(sharedSecret)
        # --------------------------
        
        # local state --------------
        msgs = [
            "Lorem",
            "ipsum",
            "dolor",
            "sit",
            "amet",
            "LEAVING"
            ]
        # --------------------------

        for m in msgs:

            # deriving ephemeral key ---
            mKey:bytes = session.deriveNextKey()
            # --------------------------
            
            # sending message ----------
            data:bytes   = m.encode("utf-8")
            packet:bytes = enc(data, mKey)
            conn.send(packet)
            
            print(f"[SEND] Alice: ({keyFormatted(mKey)}) {m}")
            # --------------------------
    
    @staticmethod
    def bob(conn): 
        # establishing session -----
        sharedSecret = STSHandshake.bob(conn)
        session      = SessionKeys(sharedSecret)
        # --------------------------

        # local state --------------
        aliceLeft:bool = False
        # --------------------------

        while not aliceLeft:

            # deriving ephemeral key ---
            mKey:bytes = session.deriveNextKey()
            # --------------------------

            # receiving message --------
            packet:bytes = conn.recv()
            data:bytes   = dec(packet, mKey)
            m:str        = data.decode("utf-8")
            
            print(f"[RECV] Bob: ({keyFormatted(mKey)}) {m}")
            # --------------------------

            # interpreting message -----
            aliceLeft = (m == "LEAVING")
            # --------------------------

        print("Alice just left. Life has no meaning.")    

if __name__ == '__main__':
    from gen_certs import *
    
    generate_all_certificates()
    cleanup_csr_files()
    
    
    parentConn, childConn = Pipe()
    p1 = Process(target=SimpleProcess.alice, args=(parentConn,))
    p2 = Process(target=SimpleProcess.bob, args=(childConn,))
    p1.start(); p2.start()
    p1.join(); p2.join()