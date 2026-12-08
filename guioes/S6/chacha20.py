#####################################################################################
## File IO ##
#####################################################################################
from os import path

def readBytes(filepath: str) -> bytes:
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
## Script IO ##
#####################################################################################
from sys import argv, exit
from os import urandom

def hint():
    ITALIC, RESET = "\x1B[3m", "\x1B[0m"
    
    print("Usage:",
        f"\n  {ITALIC}python {path.basename(__file__)} setup <fkey>{RESET}",
        f"\n  Generate a key into a <fkey>.key file.",
        f"\n"
        f"\n  {ITALIC}python {path.basename(__file__)} <enc|dec> <fdata> <fkey>{RESET}",
        f"\n  Encode/decode <fdata> into <fdata>.<enc|dec> file.",
        f"\n"
        )
    exit(1)

if __name__ == "__main__":
    if len(argv) < 2: hint()

    match argv[1]:
        case "setup":
            if len(argv) != 3: hint()

            # generate key
            # serves as keystream seed (internally combined with nonce for uniqueness)
            fkeyOut = urandom(KEY_BYTESIZE)

            # output
            writeBytes(f"{argv[2]}.key", fkeyOut)

        case "enc":
            if len(argv) != 4: hint()

            # resolve key
            fkey = readBytes(f"{argv[3]}.key")
            
            # resolve data
            fdataIn = readBytes(f"{argv[2]}") 
            fdataOut = enc(fdataIn, fkey)

            # output
            writeBytes(f"{argv[2]}.enc", fdataOut)

        case "dec":
            if len(argv) != 4: hint()

            # resolve key
            fkey = readBytes(f"{argv[3]}.key")
            
            # resolve data
            fdataIn = readBytes(f"{argv[2]}")
            fdataOut = dec(fdataIn, fkey)

            # output
            writeBytes(f"{argv[2]}.dec", fdataOut)

        case _:
            hint()    

    """
    python chacha20.py setup lorem;
    python chacha20.py enc lorem.txt lorem;
    python chacha20.py dec lorem.txt.enc lorem
    """