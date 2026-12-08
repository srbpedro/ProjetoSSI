#####################################################################################
## File IO ##
#####################################################################################
from os.path import isfile

def readBytes(filepath:str) -> bytes:
    if not isfile(filepath):
        return None
    with open(filepath, 'rb') as file:
        bytestream = file.read()
    return bytestream

def writeBytes(filepath:str, bytestream:bytes) -> None:
    with open(filepath, 'wb') as file:
        file.write(bytestream)

#####################################################################################
## Authenticated Encryption ##
#####################################################################################
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from os import urandom

KEY_BYTESIZE   = 256 // 8
NONCE_BYTESIZE = 128 // 8

def authEnc(data:bytes, key:bytes, associated:bytes=None) -> bytes:
    
    # GCM combines encryption and authentication in one operation
    # a tag is automatically appended to the ciphertext
    
    nonce   = urandom(NONCE_BYTESIZE)
    encData = AESGCM(key).encrypt(nonce, data, associated)
    
    return nonce + encData 

def authDec(packet:bytes, key:bytes, associated:bytes=None) -> bytes:
    
    nonce   = packet[:NONCE_BYTESIZE]
    encData = packet[NONCE_BYTESIZE:]

    try:
        data = AESGCM(key).decrypt(nonce, encData, associated)
        return data
    except Exception as e:
        print(f"Authenticaed decryption fail: {e}")
        raise

#####################################################################################
## Key Derivation ##
#####################################################################################
from cryptography.hazmat.primitives.kdf import KeyDerivationFunction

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
from os      import urandom
from os.path import basename

def hint():
    ITALIC, RESET = "\x1B[3m", "\x1B[0m"
    hints = {
        "<enc|dec> <fdata>": 
        "Encode/decode <fdata> into <fdata>.<enc|dec> file.",
    }
    
    print("Usage:")
    for c, d in hints.items():
        print(f"  {ITALIC}python {basename(__file__)} {c} {RESET}")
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

            # resolve key
            salt = urandom(SALT_BYTESIZE)
            key  = deriveKey(KEY_BYTESIZE, salt, insertPwd())
            
            # resolve packet
            packet = salt + authEnc(data, key)
    
            # output
            writeBytes(f"{argv[2]}.enc", packet)

        case "dec": # packet->data

            # read packet
            packet = readBytes(f"{argv[2]}")
            
            # resolve key
            salt = packet[:SALT_BYTESIZE]
            key  = deriveKey(KEY_BYTESIZE, salt, insertPwd())
            
            # resolve data
            try:
                data = authDec(packet[SALT_BYTESIZE:], key)
            except Exception as e:
                print(f"Decryption failed: Wrong password or corrupt file.")
                exit(1)

            # output
            writeBytes(f"{argv[2]}.dec", data)

        case _:
            hint()    


"""
packet structure: [salt] + [nonce] + [ciphertext + tag]
note: salt not under authentication layer, can be tampered with

"""