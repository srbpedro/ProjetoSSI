from dataclasses import dataclass, field
from datetime import datetime
import datetime
from typing import Any
from crypto import getCommonName
from cryptography.x509 import Certificate


@dataclass(slots = True)
class Envelope:

    nr:         int
    origName:   Any
    destName:   Any
    dataEnc:    bytes  # == dataKey.encrypt(bson{ msg, origIdSk.sign(msg) }) 
    dataKeyEnc: bytes  # == destIdPk.encrypt(dataKey)
    timestamp:  datetime
    seen:       bool = False


    
    def __str__(self):
        return "Envelope(" + ", ".join([
            f"nr={self.nr}",
            f"from={self.origName}",
            f"to={self.destName}",
            f"timestamp={self.timestamp}",
            f"seen={self.seen}"
            f"bodySize={len(self.dataEnc)} bytes)"            
        ]) + ")" 



@dataclass(slots = True)
class Account:

    name:     Any
    cert:     Certificate
    inbox:    list[Envelope] = field(default_factory = list)
    msgCount: int            = field(init = False, default = 0)



    def __str__(self):
        return "Account(" + ", ".join([
            f"name={self.name}",
            f"cert={self.cert}",
            f"inbox_size={len(self.inbox)}",
            f"msgCount={self.msgCount}",
            f"unread={sum(1 for msg in self.inbox if not msg.seen)}"
        ]) + ")"



@dataclass(slots = True)
class AccountManagerException(BaseException):
    """
        Raised when something goes wrong within account manager logic.
    """
    msg: str = "Something went wrong in the account manager."
    
    def __post_init__(self): self.args = (self.msg, )



@dataclass(slots = True)
class AccountManagerAuthzException(AccountManagerException):
    """
        Raised on unsuccessful login into existing account.
    """
    msg: str = "Login failed."
    
    def __post_init__(self): self.args = (self.msg, )
    
    

@dataclass(slots = True)
class AccountManager:
    
    accounts: dict[Any, Account] = field(default_factory = dict)

    

    def __str__(self):
        return "AccountManager(" + ", ".join([
                f"nrAccounts={len(self.accounts)}",
                f"accounts=[{", ".join(f"{name}" for name in self.accounts.keys())}]"    
        ]) + ")"



    def signInOrRegister(self, cert: Certificate):
        
        cn = getCommonName(cert)
        if not cn:
            raise AccountManagerAuthzException("Access denied, no common name found in cert.")

        acc = self.accounts.get(cn)
        if acc is None:
            self.accounts[cn] = Account(name = cn, cert = cert,)
            
        else:
            if acc.cert.public_key() != cert.public_key():
                raise AccountManagerAuthzException("Access denied, public key mismatch for the given account.")

    def getAccount(self, name: str) -> Account | None:
        
        return self.accounts.get(name, None)   