from sys import argv, exit
from string import ascii_uppercase as alphabet
import cesar

###################################################################

def caesarAttack(str, known):
    for key in alphabet:
        result = cesar.caesarDecode(key, str)        
    
        # if any( [word in result for word in known] )
        for word in known:
            if word in result:
                return key, result
    
    return None, None    

###################################################################

if __name__ == "__main__":

    def error():
        print("Usage: python cesar_attack.py <msg> <known_word1> [known_word2, ...]")
        exit(1)

    argvRules = [
        len(argv) >= 3,
    ]

    if (not all(argvRules)):
        error()

    msg = cesar.preproc(argv[1])
    known = [ cesar.preproc(w) for w in argv[3:] ]

    key, result = caesarAttack(msg, known)
    if key and result:
        print(key)
        print(result)
