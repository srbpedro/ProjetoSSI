# secureChannel.py

import os
from typing import Any, Callable

from bsonChannel import BsonChannel, BsonStreamException, BsonStreamEmptyReadException
from dataclasses import dataclass, field
from crypto import *
import bson


@dataclass(slots = True)
class SecureChannelException(Exception):
    """
    Raised if anything goes wrong within SecureChannel logic.
        
    """
    msg: str = "Something went wrong in the secure channel."

    def __post_init__(self): self.args = (self.msg, )
   
    
@dataclass(slots = True)
class SecureChannelHandshakeException(SecureChannelException):
    """
        Raised if something goes wrong during handshake, which
        should maybe induce a disconnection routine.
        
    """
    msg: str = "Something went wrong in the secure channel's handshake."


@dataclass(slots = True)
class SecureChannelEmptyReadException(SecureChannelException):
    """
        Raised when reading fails.
        Most likely there's nothing to read at all, which
        should maybe induce a disconnection routine.
        
    """
    msg: str = "Nothing to read."

    
@dataclass(slots = True)
class SecureChannelNotHandshakenException(SecureChannelException):
    """
        Raised when trying to communicate before handshake.
        
    """
    msg: str = "Can't use secure channel before handshaking."

    

@dataclass(slots=True)
class SecureChannel:
    """
        With this class, MITM-proof documents can be sent and received through
        a preemptively initialised clear (i.e. insecure) Channel.
    
    """
    
    channel:    BsonChannel
    identity:   Identity
    logInfoFn:  Callable    = lambda s: ...
    logErrFn:   Callable    = lambda s: ...    
    sessionKey: bytes       = field(init = False, default = None)
    peerCert:   Certificate = field(init = False, default = None)
    sendCount:  int         = field(init = False, default = 0)
    recvCount:  int         = field(init = False, default = 0)
    
    @property
    def handshaken(self) -> bool:
        return self.sessionKey not in (None, b"")
    
    @property
    def peerName(self) -> None | str:
        
        if self.peerCert is None:
            return None
        else:
            self.peerCert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)    
    
    
    def _encrypt(self, nonce: int, ptext: bytes, aad: bytes = None) -> bytes:
        return encrypt(self.sessionKey, nonce, ptext, aad)
    
    
    def _decrypt(self, nonce: int, ctext: bytes, aad: bytes = None) -> bytes:
        return decrypt(self.sessionKey, nonce, ctext, aad)        
    
    
    
    async def send(self, doc: dict[str, Any]):
        """
            Encrypt and then send a document.
        
        """
        
        nonce   = os.urandom(12)
        aad     = self.sendCount.to_bytes(8, 'little')
        payload = self._encrypt(nonce, bson.encode(doc), aad)
        
        await self.channel.send({"nonce": nonce, "payload": payload})
        self.sendCount += 1
        
        self.logInfoFn("⇗ " + BsonChannel.logFormat(doc, maxLen=30))
    
    
    
    async def recv(self) -> dict[str, Any]: 
        """
            Receive and then decrypt a document.
        
        """
        
        if not self.handshaken:
            raise SecureChannelNotHandshakenException()

        try:
            data = await self.channel.recv()
        
        except BsonStreamEmptyReadException as e:
            raise SecureChannelEmptyReadException()
        
        except BsonStreamException as e:
            raise SecureChannelException(f"Failed to read encrypted document: {e}") from e

        nonce      = data.get("nonce")
        payloadEnc = data.get("payload")
        
        if nonce is None or payloadEnc is None:
            raise SecureChannelException("Invalid encrypted document format: missing 'nonce' or 'payload'")

        try:
            aadExpected = self.recvCount.to_bytes(8, "little")
            payload     = self._decrypt(nonce, payloadEnc, aadExpected)
        except Exception as e:            
            self.logErrFn(f"Decryption failed: {e}")
            raise SecureChannelException("Decryption failed.") from e
        
        self.recvCount += 1

        try:
            doc = bson.decode(payload)
        
        except Exception as e:
            self.logErrFn(f"BSON decode failed: {e}")
            raise SecureChannelException("BSON decode failed.") from e

        self.logInfoFn("⇘ " + BsonChannel.logFormat(doc, maxLen = 30))
        
        return doc
    
    
    
    async def request(self, doc: dict[str, Any]) -> dict[str, Any]:
        """
            Send and then receive with a single call.

        """
        
        await self.send(doc)
        return await self.recv()
    
    
    async def serverHandshake(self):
        """
            Station-to-station handshake where client=Alice and server=Bob...

            1. client generates a DH keypair (clientSk, clientPk) and sends its public key to the server

            2. server replies with...
                2.1. server's own DH public key
                2.2. server's Sig(serverPk, clientPk)
                2.3. server's identity cert, to extract server's identity pk for client-side sig verification
            
            3. client replies with...
                3.1. client's Sig(clientPk, serverPk)
                3.2. client's identity cert, to extract client's identity pk for server-side sig verification

            4. client generates shared secret from (clientSk, serverPk) and derives ephemeral key from it
        
        """
        
        serverIdSk: RSAPrivateKey = self.identity.idSk
        serverCert: Certificate   = self.identity.cert
        caCert:     Certificate   = self.identity.issuerCert 
        
        #
        # STS Step 1
        #
        try:
            request = await self.channel.recv()
        except Exception as e:
            raise SecureChannelHandshakeException(f"Failed in communication. {e}")
        
        clientPk = decodePk(request["cli_pk"])
        
        self.logInfoFn(f"Handshake: 1/3 done.")
        
        #
        # STS Step 2
        #
        
        serverSk      = createParams().generate_private_key()
        serverPk      = serverSk.public_key()
        serverSigData = encodePk(serverPk) + encodePk(clientPk)
        try:
            response = await self.channel.request( 
            {
                "srv_pk" : encodePk(serverPk),
                "srv_sig": sign(serverIdSk, serverSigData),
                "srv_crt": encodeCert(serverCert)
            }
        )
        except Exception as e:
            raise SecureChannelHandshakeException(f"Failed in communication. {e}")
        
        self.logInfoFn(f"Handshake: 2/3 done.")
        
        #
        # STS Step 3
        #
        
        clientSig  = response["cli_sig"]
        clientCert = decodeCert(response["cli_crt"])
        try:
            verifyCert(clientCert, caCert)
        except Exception as e:
            raise SecureChannelHandshakeException(f"Client's cert failed verification. {e}") 
        
            
        clientIdPk    = clientCert.public_key()
        clientSigData = encodePk(clientPk) + encodePk(serverPk)
        try:
            verifySig(clientIdPk, clientSig, clientSigData)
        except Exception as e:
            raise SecureChannelHandshakeException(f"Client's sig failed verification. {e}")
        
        self.logInfoFn(f"Handshake: 3/3 done.")

        # 
        # STS done!
        # 
        
        sharedSecret    = serverSk.exchange(clientPk)
        self.sessionKey = createKdf().derive(sharedSecret)
        self.peerCert   = clientCert
        self.sendCount  = 0
        self.recvCount  = 0
        
        self.logInfoFn(f"Session key: 0x{self.sessionKey.hex()[:10]}...")       
    
    
    async def clientHandshake(self):
        """
            Performs a handshake in order to establish a session key.
            
            Station-to-station handshake where client=Alice and server=Bob...

            1. client generates a DH keypair (clientSk, clientPk) and sends its public key to the server

            2. server replies with...
                2.1. server's own DH public key
                2.2. server's Sig(serverPk, clientPk)
                2.3. server's identity cert, to extract server's identity pk for client-side sig verification
            
            3. client replies with...
                3.1. client's Sig(clientPk, serverPk)
                3.2. client's identity cert, to extract client's identity pk for server-side sig verification

            4. client generates shared secret from (clientSk, serverPk) and derives ephemeral key from it
        
        """
        
        clientIdSk: RSAPrivateKey = self.identity.idSk
        clientCert: Certificate   = self.identity.cert
        caCert:     Certificate   = self.identity.issuerCert    
        
        #
        # STS Step 1
        #
        
        clientSk = createParams().generate_private_key()
        clientPk = clientSk.public_key()
        try:
            response = await self.channel.request(
                {
                    "cli_pk": encodePk(clientPk)
                }
            )
        except Exception as e:
            raise SecureChannelHandshakeException(f"Failed in communication. {e}")
        
        self.logInfoFn("Handshake: 1/3 done.")
        
        # 
        # STS Step 2
        # 
        
        serverPk   = decodePk(response["srv_pk"])
        serverSig  = response["srv_sig"]
        serverCert = decodeCert(response["srv_crt"])
        try:
            verifyCert(serverCert, caCert)
        except Exception as e:
            raise SecureChannelHandshakeException(f"Server's cert failed verification. {e}") 
        
        serverIdPk    = serverCert.public_key() 
        serverSigData = encodePk(serverPk) + encodePk(clientPk)
        try:
            verifySig(serverIdPk, serverSig, serverSigData)
        except Exception as e:
            raise SecureChannelHandshakeException(f"Server's sig failed verification. {e}")
            
        self.logInfoFn("Handshake: 2/3 done.")
        
        # 
        # STS Step 3
        #
        
        clientSigData = encodePk(clientPk) + encodePk(serverPk)
        try:
            await self.channel.send( 
                {
                    "cli_sig":  sign(clientIdSk, clientSigData),
                    "cli_crt": encodeCert(clientCert), 
                }
            )
        except Exception as e:
            raise SecureChannelHandshakeException(f"Failed in communication. {e}")
        
        
        self.logInfoFn("Handshake: 3/3 done.")
        
        # 
        # STS done!
        # 
        
        sharedSecret    = clientSk.exchange(serverPk) 
        self.sessionKey = createKdf().derive(sharedSecret)
        self.peerCert   = serverCert
        self.sendCount  = 0
        self.recvCount  = 0
        
        self.logInfoFn(f"Session key: 0x{self.sessionKey.hex()[:10]}...")

