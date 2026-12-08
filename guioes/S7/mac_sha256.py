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
## Hashing ##
#####################################################################################
from cryptography.hazmat.primitives import hashes

KEY_BYTESIZE = 256 // 8

def h(x:bytes) -> bytes:
    d = hashes.Hash(hashes.SHA256())
    d.update(x)
    return d.finalize()

#####################################################################################
## Script IO ##
#####################################################################################
from sys import argv, exit
from os import urandom

def hint():
    ITALIC, RESET = "\x1B[3m", "\x1B[0m"
    hints = {
        "setup <fkey>": 
        "Generate a key into a <fkey>.key file.",
    
        "mac <fdata> <fkey>":
        "Compute mac(<fkey>, <fdata>) into <fdata>.mac file.",
    
        "ver <fdata> <fkey>":
        "Verify if <fdata>.mac == mac(<fkey>, <fdata>).",
    }
    
    print("Usage:")
    for c, d in hints.items():
        print(f"  {ITALIC}python {path.basename(__file__)} {c} {RESET}")
        print(f"  {d}")
        print()
    exit(1)

if __name__ == "__main__":
    if len(argv) < 2: hint()

    match argv[1]:
        case "setup":
            if len(argv) != 3: hint()

            # generate key
            key = urandom(KEY_BYTESIZE)

            writeBytes(f"{argv[2]}.key", key)

        case "mac":
            if len(argv) != 4: hint()

            # resolve key, data, mac
            key  = readBytes(f"{argv[3]}.key")
            data = readBytes(f"{argv[2]}") 
            mac  = h(key + data)

            writeBytes(f"{argv[2]}.mac", mac)

        case "ver":
            if len(argv) != 4: hint()

            # resolve key, data, mac
            key   = readBytes(f"{argv[3]}.key")
            data  = readBytes(f"{argv[2]}")
            mac   = h(key + data)
            macIn = readBytes(f"{argv[2]}.mac") 

            print(f"Message is {'mint' if (mac == macIn) else 'corrupted'}!")

        case _:
            hint()    
