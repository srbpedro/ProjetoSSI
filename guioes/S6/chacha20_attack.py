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

NONCE_BYTESIZE = 128 // 8

"""
Tampering plaintext by bit-flipping the ciphertext...

ARITHMETIC RULES:
1. c = p XOR k <=> k = c XOR p
2. XOR is associative and commutative

WHAT WE KNOW IN i-TH POSITION:
-> c
-> p
-> p'

WHAT WE WANT IN i-TH POSITION:
-> c' = p' XOR k                                      
      = p' XOR (c XOR p)   {1}   
      = c  XOR (p' XOR p)  {2}                                              

"""
def integrityAttack(c:bytes, i:int, pi:str, _pi:str) -> bytes:
    XOR  = lambda a, b: a^b
    MXOR = lambda A, B: bytes(map(XOR, A, B))

    assert(len(pi) == len(_pi))

    ci  = c[i : i+len(_pi)]
    _ci = MXOR(ci, MXOR(_pi, pi))

    return c[:i] + _ci + c[i+len(_ci) : ]

#####################################################################################
## Script IO ##
#####################################################################################
from sys import argv, exit

def hint():
    ITALIC, RESET = "\x1B[3m", "\x1B[0m"
    
    print("Usage:",
        f"\n  {ITALIC}python {path.basename(__file__)} <cdata> <i> <pdata[i]> <pdata'[i]>{RESET}",
        f"\n  Replace <pdata[i]> with <pdata'[i]>post-decryption.",
        f"\n  REQUIRED: <pdata[i]> and <pdata'[i]> have equal length.",
        f"\n"
        )
    exit(1)


if __name__ == "__main__":

    if len(argv) != 5:
        hint()

    if (len(argv[3].encode('utf-8')) != len(argv[4].encode('utf-8'))):
        hint()

    data = readBytes(argv[1])

    # processes only the message, nonce is added back on output
    # the fact that we can do this proves there's zero diffusion in stream ciphers

    _c = integrityAttack(
        c=   data[NONCE_BYTESIZE : ],
        i=   int(argv[2]),
        pi=  argv[3].encode('utf-8'),
        _pi= argv[4].encode('utf-8')
    )

    writeBytes(f"{argv[1]}.attck", data[ : NONCE_BYTESIZE] + _c)

    """
    POWERSHELL: [System.IO.File]::WriteAllText("$pwd\test.txt", "Hello World")
    python cfich_chacha20.py setup k.key
    python cfich_chacha20.py enc test.txt k.key
    python chacha20_int_attack.py test.txt.enc 0 "H" "V"
    python cfich_chacha20.py dec test.txt.enc.attck k.key
    cat "test.txt"   # "Vello World"
    """
