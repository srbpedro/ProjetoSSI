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
## Encryption ##
#####################################################################################
from cryptography.hazmat.primitives.ciphers import Cipher
from os import urandom

KEY_BYTESIZE   = 256 // 8
NONCE_BYTESIZE = 128 // 8

def StreamCipher(key:bytes, nonce:bytes) -> Cipher:
    from cryptography.hazmat.primitives.ciphers.algorithms import AES256
    from cryptography.hazmat.primitives.ciphers.modes      import CTR
    
    return Cipher(algorithm=AES256(key), mode=CTR(nonce))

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
## Authentication ##
#####################################################################################

HMAC_BYTESIZE = 256 // 8

def hmac(data:bytes, k:bytes) -> bytes:
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.hmac   import HMAC
    
    d = HMAC(k, SHA256()) 
    d.update(data)
    return d.finalize()

def authEnc(data:bytes, encKey:bytes, hmacKey:bytes) -> bytes:
    
    # encrypt
    encData = enc(data, encKey)
    
    # resolve mac hash
    mac = hmac(encData, hmacKey)

    # wrap
    return mac + encData 

def authDec(packet:bytes, encKey:bytes, hmacKey:bytes) -> bytes:
    
    # unwrap
    mac, encData = packet[:HMAC_BYTESIZE], packet[HMAC_BYTESIZE:]

    # resolve mac hash
    if (mac != hmac(encData, hmacKey)):
        print("HMAC Verification Fail - This packet seems corrupted.")
    
    # decrypt
    return dec(encData, encKey)

#####################################################################################
## Key Derivation ##
#####################################################################################
from cryptography.hazmat.primitives.kdf import KeyDerivationFunction
from typing import Tuple

SALT_BYTESIZE = 256 // 8

def Kdf(bytesize:int, salt:bytes) -> KeyDerivationFunction:
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.hashes     import SHA256
    
    return PBKDF2HMAC(
        algorithm=SHA256(),
        length=bytesize,
        salt=salt,
        iterations=1_200_000
        )

def deriveKey(bytesize:int, salt:bytes, master:bytes) -> bytes:
    return Kdf(bytesize, salt).derive(master)


#####################################################################################
## Script IO ##
#####################################################################################
from getpass import getpass
from sys     import argv, exit
from os      import path, urandom

def hint():
    ITALIC, RESET = "\x1B[3m", "\x1B[0m"
    hints = {
        "<enc|dec> <fdata>": 
        "Encode/decode <fdata> into <fdata>.<enc|dec> file.",
    }
    
    print("Usage:")
    for c, d in hints.items():
        print(f"  {ITALIC}python {path.basename(__file__)} {c} {RESET}")
        print(f"  {d}")
        print()
    exit(1)

if __name__ == "__main__":
    if len(argv) != 3: hint()

    insertPwd = lambda: getpass(echo_char="*").encode("utf-8")

    match argv[1]:
        case "enc": # data->packet

            # read data
            data = readBytes(f"{argv[2]}") 

            # resolve keys
            salt            = urandom(SALT_BYTESIZE)
            derived         = deriveKey(KEY_BYTESIZE+HMAC_BYTESIZE, salt, insertPwd())
            encKey, hmacKey = derived[:KEY_BYTESIZE], derived[KEY_BYTESIZE:]
            
            # resolve packet
            packet = salt + authEnc(data, encKey, hmacKey)

            # output
            writeBytes(f"{argv[2]}.enc", packet)

        case "dec": # packet->data

            # read authed packet
            packet = readBytes(f"{argv[2]}")
            
            # resolve keys
            salt            = packet[:SALT_BYTESIZE]
            derived         = deriveKey(KEY_BYTESIZE+HMAC_BYTESIZE, salt, insertPwd())
            encKey, hmacKey = derived[:KEY_BYTESIZE], derived[KEY_BYTESIZE:]

            # resolve data
            data = authDec(packet[KEY_BYTESIZE:], encKey, hmacKey)

            # output
            writeBytes(f"{argv[2]}.dec", data)

        case _:
            hint()    


"""

packet structure: [salt (32)] + [HMAC (32)] + [nonce (16)] + [ciphertext]

"""