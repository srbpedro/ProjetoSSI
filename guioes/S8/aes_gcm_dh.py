#####################################################################################
## Authenticated Encryption ##
#####################################################################################
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from os import urandom

KEY_BYTESIZE   = 256 // 8
NONCE_BYTESIZE = 128 // 8

def authEnc(data:bytes, key:bytes, associated:bytes=b'') -> bytes:
    
    # GCM combines encryption and authentication in one operation
    # a tag is automatically appended to the ciphertext
    
    nonce   = urandom(NONCE_BYTESIZE)
    encData = AESGCM(key).encrypt(nonce, data, associated)
    
    return nonce + encData 

def authDec(packet:bytes, key:bytes, associated:bytes=b'') -> bytes:
    
    nonce   = packet[:NONCE_BYTESIZE]
    encData = packet[NONCE_BYTESIZE:]

    try:
        data = AESGCM(key).decrypt(nonce, encData, associated)
        return data
    except Exception as e:
        print(f"Authenticaed decryption fail: {e}")
        raise

#####################################################################################
## Key Exchange ##
#####################################################################################
from cryptography.hazmat.primitives.asymmetric.dh import DHParameters
from cryptography.hazmat.primitives.asymmetric.dh import DHParameterNumbers
from cryptography.hazmat.primitives.asymmetric.dh import DHPrivateKey
from cryptography.hazmat.primitives.asymmetric.dh import DHPublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh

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

serialPublicKey = lambda k: k.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

deserialPublicKey = lambda b: serialization.load_pem_public_key(b) 

def handshake(conn) -> bytes:
    """Generates private+public keys and returns shared secret"""

    # Generate my keys
    thisSk:DHPrivateKey = parameters.generate_private_key()
    thisPk:DHPublicKey  = thisSk.public_key()

    # Send my public key
    conn.send(serialPublicKey(thisPk))
    
    # Fetch peer's public key
    peerPk:DHPublicKey = deserialPublicKey(conn.recv())
    
    # Generate shared secret
    return thisSk.exchange(peerPk)


#####################################################################################
## Key Derivation ##
#####################################################################################
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes   import SHA256

def derive(secret:bytes) -> bytes:
    return HKDF(
        algorithm=SHA256(),
        length=32,
        salt=None,
        ).derive(secret)

class SessionKeys:
    """Derive multiple keys from a single shared secret"""

    def __init__(self, sharedSecret: bytes):
        # Uses HKDF with info parameter to derive different keys
        self.sharedSecret = sharedSecret
        self.msgCount     = 0
    
    def deriveNextKey(self) -> bytes:
        """Derive a unique key for each message"""
        # Different info for each message ensures unique keys
        
        info = f"message_{self.msgCount}".encode()
        self.msgCount += 1
        
        return HKDF(
            algorithm=SHA256(),
            length=32,
            salt=None,
            info=info,
        ).derive(self.sharedSecret)

#####################################################################################
## Script IO ##
#####################################################################################
from multiprocessing import Process, Pipe

ITALIC, RESET = "\x1B[3m", "\x1B[0m"

keyFormatted = lambda keyBytes: \
    f"{ITALIC}{keyBytes.hex()[:16]}...{RESET}"

def aliceProcess(conn):

    # establishing session -----
    sharedSecret = handshake(conn)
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
        packet:bytes = authEnc(data, mKey)
        conn.send(packet)
        
        print(f"[SEND] Alice: ({keyFormatted(mKey)}) {m}")
        # --------------------------
        
    
def bobProcess(conn):

    # establishing session -----
    sharedSecret = handshake(conn)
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
        data:bytes   = authDec(packet, mKey)
        m:str        = data.decode("utf-8")
        
        print(f"[RECV] Bob: ({keyFormatted(mKey)}) {m}")
        # --------------------------

        # interpreting message -----
        aliceLeft = (m == "LEAVING")
        # --------------------------

    print("Alice just left. Life has no meaning.")



if __name__ == '__main__':
    parent_conn, child_conn = Pipe()
    p1 = Process(target=aliceProcess, args=(parent_conn,))
    p2 = Process(target=bobProcess, args=(child_conn,))
    p1.start(); p2.start()
    p1.join(); p2.join()