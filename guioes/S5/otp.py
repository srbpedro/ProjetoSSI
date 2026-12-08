import sys
import os

###################################################################

def readBytes(file_path: str) -> bytes:
    if not os.path.isfile(file_path):
        print(f"Error: File '{file_path}' not found.")
        sys.exit(1)
    with open(file_path, 'rb') as file:
        byte_stream = file.read()
    return byte_stream


def writeBytes(file_path: str, byte_stream: bytes):
    with open(file_path, 'wb') as file:
        file.write(byte_stream)

###################################################################

def otp(key: bytes, message: bytes) -> bytes:
    assert len(key) >= len(message)
    result = [b1 ^ b2 for b1, b2 in zip(key, message)]
    return bytes(result)

###################################################################

def generate_bytes(n_bytes: int) -> bytes:
    return os.urandom(n_bytes)

###################################################################

def aux_enc_dec(key_file: str, message_file: str, mode: str):
    key_file = sys.argv[2]
    message_file = sys.argv[3]

    if not os.path.isfile(key_file):
        print(f"Error: Key file '{key_file}' not found.")
        sys.exit(1)
    if not os.path.isfile(message_file):
        print(f"Error: Message file '{message_file}' not found.")
        sys.exit(1)

    key = readBytes(key_file)
    message = readBytes(message_file)

    if len(message) > len(key):
        print(f"Error: Key must not be shorter than message (key={len(key)}, msg={len(message)})")
        sys.exit(1)

    if mode == 'enc':
        result = otp(key, message)
        writeBytes(message_file + '.enc', result)
    else:
        result = otp(key, message)
        writeBytes(message_file + '.dec', result)

###################################################################

if __name__ == "__main__":
    """
    Sample command sequence:

    python otp.py setup 1000000 k.key
    echo "Hello World" > msg.txt
    python otp.py enc k.key msg.txt
    cat msg.txt.enc
    python otp.py dec k.key msg.txt.enc
    cat msg.txt.enc.dec
    """

    def error():
        print(
            "Usage:  python otp.py <enc|dec> <key_filename> <message_filename>" "\n\t"
                    "python otp.py setup <n_bytes> <key_filename>"
        )
        sys.exit(1)
    
    argvRules = [
        len(sys.argv) == 4,
        sys.argv[1] in ["enc", "dec", "setup"]
    ]

    if (not all(argvRules)):
        error()

    mode = sys.argv[1]

    if mode == 'setup':
        random_bytes = generate_bytes(int(sys.argv[2]))
        writeBytes(sys.argv[3], random_bytes)
    
    else:
        aux_enc_dec(sys.argv[2], sys.argv[3], mode)




