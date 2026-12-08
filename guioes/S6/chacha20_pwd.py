#####################################################################################
## File IO ##
#####################################################################################
from os import path

def readBytes(filepath:str) -> bytes:
    if not path.isfile(filepath):
        return None
    with open(filepath, 'rb') as file:
        bytestream = file.read()
    return bytestream

def writeBytes(filepath:str, bytestream:bytes) -> None:
    with open(filepath, 'wb') as file:
        file.write(bytestream)

#####################################################################################
## Crypto ##
#####################################################################################
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from os import urandom

KEY_BYTESIZE   = 256 // 8
NONCE_BYTESIZE = 128 // 8

def StreamCipher(key:bytes, nonce:bytes) -> Cipher:
    return Cipher(
        algorithm=algorithms.ChaCha20(key,nonce),
        mode=None
        )

def enc(data:bytes, k:bytes) -> bytes:
    
    # init cipher
    n = urandom(NONCE_BYTESIZE)
    e = StreamCipher(k,n).encryptor()
    
    # process data
    result = e.update(data) + e.finalize()
    
    return n + result

def dec(data:bytes, k:bytes) -> bytes:
    
    # init cipher
    n = data[:NONCE_BYTESIZE]
    d = StreamCipher(k,n).decryptor()
    
    # process data
    result = d.update(data[NONCE_BYTESIZE:]) + d.finalize()
    
    return result

#####################################################################################
## Key Derivation ##
#####################################################################################
from cryptography.hazmat.primitives.kdf import KeyDerivationFunction
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

def Kdf(salt:bytes) -> KeyDerivationFunction:
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_BYTESIZE,
        salt=salt,
        iterations=1_200_000
        )

def deriveKey(salt:bytes, master:bytes) -> bytes:
    return Kdf(salt).derive(master)

#####################################################################################
## Script IO ##
#####################################################################################
from getpass import getpass
from sys import argv, exit
from os import urandom

def hint():
    ITALIC, RESET = "\x1B[3m", "\x1B[0m"
    
    print("Usage:",
        f"\n  {ITALIC}python {path.basename(__file__)} <enc|dec> <fdata>{RESET}",
        f"\n  Encode/decode <fdata> into <fdata>.<enc|dec> file.",
        f"\n"
        )
    exit(1)

if __name__ == "__main__":
    if len(argv) != 3: hint()

    match argv[1]:
        case "enc":

            # resolve key
            salt = urandom(KEY_BYTESIZE)
            key = deriveKey(salt, getpass(echo_char="*").encode("utf-8"))
            
            # resolve data
            fdataIn = readBytes(f"{argv[2]}") 
            fdataOut = salt + enc(fdataIn, key)

            # output
            writeBytes(f"{argv[2]}.enc", fdataOut)

        case "dec":

            # resolve data in
            # reading earlier to fetch salt. key == kdf(salt, password)
            fdataIn = readBytes(f"{argv[2]}")
            
            # resolve key
            salt = fdataIn[:KEY_BYTESIZE]
            key = deriveKey(salt, getpass(echo_char="*").encode("utf-8"))
            
            # resolve data out
            fdataOut = dec(fdataIn[KEY_BYTESIZE:], key)

            # output
            writeBytes(f"{argv[2]}.dec", fdataOut)

        case _:
            hint()    

    """
    python chacha20pwd.py enc lorem.txt;
    python chacha20pwd.py dec lorem.txt.enc
    """