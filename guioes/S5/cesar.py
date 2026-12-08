from sys    import exit, argv
from string import ascii_uppercase as alphabet

###################################################################

def preproc(str):
    return "".join(
        [
            c.upper()
            for c in str
            if c.isalpha()
        ]
    )

###################################################################

def offset(letter):
    return ord(letter) - ord("A")

def caesarEncode(key, str):
    return "".join(
        [
            alphabet[ (offset(c)+offset(key)) % 26 ]
            for c in str
        ]
    )

def caesarDecode(key, str):
    return "".join(
        [
            alphabet[ (offset(c)-offset(key)) % 26 ]
            for c in str
        ]
    )

###################################################################


if __name__ == "__main__":

    def error():
        print("Usage: python cesar.py <enc|dec> <A|..|Z> <msg>")
        exit(1)

    argvRules = [
        len(argv) == 4,
        argv[1] in ["enc", "dec"],
        argv[2].isupper()
    ]

    if (not all(argvRules)):
        error()

    msg = preproc(argv[3])
    result = ""
    match (argv[1]):
        case "enc": result = caesarEncode(argv[2], msg)
        case "dec": result = caesarDecode(argv[2], msg)

    print(result)