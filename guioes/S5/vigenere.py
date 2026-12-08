from sys import argv, exit
import cesar

###################################################################

def vigenere(caesarFn, key, str):
    res = []
    keylength = len(key)
    for i in range(len(str)):
        res.append(
            caesarFn(key[i % keylength], str[i])
        )

    return "".join(res)

###################################################################


if __name__ == "__main__":

    def error():
        print("Usage: python vigenere.py <enc|dec> <key> <msg>")
        exit(1)

    argvRules = [
        len(argv) == 4,
        argv[1] in ["enc", "dec"],
        argv[2].isupper()
    ]

    if (not all(argvRules)):
        error()

    msg = cesar.preproc(argv[3])
    key = cesar.preproc(argv[2])
    res = ""
    match (argv[1]):
        case "enc": res = vigenere(cesar.caesarEncode, key, msg)
        case "dec": res = vigenere(cesar.caesarDecode, key, msg)

    print(res)