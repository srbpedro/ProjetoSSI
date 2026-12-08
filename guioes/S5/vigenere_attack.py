from sys import exit, argv
import cesar, cesar_attack, vigenere

###################################################################

def vigenereAttack(keylength, str, known):
    return "", ""

###################################################################

if __name__ == "__main__":

    def error():
        print("Usage: python vigenere_attack.py <keylength> <msg> <known_word1> [known_word2, ...]")
        exit(1)

    argvRules = [
        len(argv) > 3,
        argv[1].isdigit(),
    ]

    if (not all(argvRules)):
        error()

    keylength = int(argv[1])
    msg = cesar.preproc(argv[2])
    known = [ cesar.preproc(w) for w in argv[3:] ]

    key, res = vigenereAttack(keylength, msg, known)
