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
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from os import urandom

KEY_BYTESIZE   = 256 // 8
BLOCK_BYTESIZE = 128 // 8

def BlockCipher(key:bytes, ivector:bytes) -> Cipher:
    return Cipher(
        algorithm=algorithms.AES256(key),
        mode=modes.CBC(ivector)
        )

def enc(data:bytes, k:bytes) -> bytes:
    
    # init cipher
    iv = urandom(BLOCK_BYTESIZE)
    e  = BlockCipher(k,iv).encryptor()
    
    # process (padded) data
    dataPad = pad(data, BLOCK_BYTESIZE)
    result  = e.update(dataPad) + e.finalize()
    
    return iv + result

def dec(data:bytes, k:bytes) -> bytes:

    # init cipher
    iv = data[:BLOCK_BYTESIZE]
    d  = BlockCipher(k,iv).decryptor()
    
    # process (unpadded) data
    dataUnpad = unpad(data[BLOCK_BYTESIZE:], BLOCK_BYTESIZE)
    result    = d.update(dataUnpad) + d.finalize()
    
    return result

#####################################################################################
## Padding ##
#####################################################################################
import cryptography.hazmat.primitives.padding as padding
from   cryptography.hazmat.primitives.padding import PaddingContext

def Padding(bytesize:int) -> PaddingContext:
    return padding.PKCS7(8 * bytesize)

def pad(data:bytes, blockBytesize:int) -> bytes:
    padder = Padding(blockBytesize).padder()
    return padder.update(data) + padder.finalize()

def unpad(data:bytes, blockBytesize:int) -> bytes:
    unpadder = Padding(blockBytesize).unpadder()
    return unpadder.update(data) + unpadder.finalize()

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
            # serves as keystream seed (combined with a nonce for uniqueness)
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
    python aes_cbc.py setup lorem;
    python aes_cbc.py enc lorem.txt lorem;
    python aes_cbc.py dec lorem.txt.enc lorem
    """