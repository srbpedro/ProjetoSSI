# alarmClient.py

import asyncio
import logging
from typing import Any, Callable, Protocol
import bson
from bsonChannel import BsonChannel
from ui import ReplUserInterface, UserInterface
from os import urandom
from crypto import (
    Identity,
    asymDecrypt, asymEncrypt,
    symDecrypt, symEncrypt,
    decodeCert, sign, verifyCert, verifySig
)
from secureChannel import SecureChannel, SecureChannelEmptyReadException, SecureChannelHandshakeException
from dataclasses import dataclass
import pki

logging.basicConfig(
    level =  logging.INFO,
    format = "%(message)s",
)


class CommandHandler(Protocol):
    async def handle(self, command: dict[str, Any]) -> str:
        ...


@dataclass(slots = True)
class WriteCommandHandler:
    """
    Handles the 'write' command: posts e2ee message destined to a given account.
    
    Pseudocode of msg writing algorithm (Orig -> Server -> Dest):
    
      - Orig requests Server for Dest's cert.
      - Server responds with Dest's cert and awaits the envelope.
      - Orig verifies Dest's cert and extracts destIdPk (public identity key).
      - Orig signs msg and encrypts (msg,sig) with a random symmetric key...
      
          sig     = origIdSk.sign(msg)
          data    = BSON{ "msg"->msg, "sig"->sig }
          dataKey = urandom(32)
          dataEnc = dataKey.encrypt(data)
    
      - Orig builds envelope with dataKey-encrypted data and destIdPk-encrypted dataKey (KEM-DEM)...         
          
          dataKeyEnc = destIdPk.encrypt(dataKey)
          envelope   = BSON{ "data_key_enc"->dataKeyEnc, "data_enc"->dataEnc }
    """
    
    schannel: SecureChannel
    logInfoFn: Callable = lambda s: ...
    logErrFn: Callable = lambda s: ...
    
    @property
    def idSk(self): return self.schannel.identity.idSk
    
    @property
    def caCert(self): return self.schannel.identity.issuerCert

    async def handle(self, command: dict[str, Any]) -> str:
        dest = command.get("dest")
        msg = command.get("msg")
        
        if not dest or not msg:
            return "Typo. Missing 'dest' or 'msg' in command."
        
        #
        # Get destIdPk.
        #
        
        response = await self.schannel.request(
            {
                "type":    "getCert",
                "account": dest,
            }
        )
        if response.get("status") != "ok":
            return f"Failed getting destination's cert. {response.get('message', 'Unknown reason.')}"

        destCert = decodeCert(response["cert"])
        verifyCert(destCert, self.caCert)
        destIdPk = destCert.public_key()

        #
        # Sign the message into an authenticated data pair.
        # 
        
        data = bson.encode(
            {
                "msg": msg,
                "sig": sign(self.idSk, msg.encode("utf-8"))
            }
        )
        
        # 
        # Encrypt the authenticated data with a random symmetric key.
        # Then encrypt this key with destIdPk.
        #
        
        dataKey    = urandom(32)
        dataEnc    = symEncrypt(dataKey, data)
        dataKeyEnc = asymEncrypt(destIdPk, dataKey)

        # 
        # Send the envelope.
        # 
         
        response = await self.schannel.request(
            {
                "type":       "postEnvelope",
                "dest":       dest,
                "dataEnc":    dataEnc,
                "dataKeyEnc": dataKeyEnc
            }
        )
        if response.get("status") != "ok":
            return f"Failed posting envelope. {response.get('message', 'Unknown reason.')}"
        
        return "Message sent."


@dataclass(slots = True)
class ReadCommandHandler:
    """
    Handles the 'read' command: gets unseen e2ee messages, marking them seen in the process.
        [all]:  brings previously seen messages as well.
        [from]: brings only messages originated from a given account.
    
    Pseudocode of msg reading algorithm (Orig -> Server -> Dest):
      - Dest requests envelopes.
      - Server responds with each envelope together with its origin's cert.
      <for each envelope>
      - Dest verifies cert and extracts origIdPk.
      - Dest decrypts dataKeyEnc with destIdSk and (msg,sig) with dataKey...
          
          dataKey = destIdSk.decrypt(dataKeyEnc)
          data    = dataKey.decrypt(dataEnc)
          msg,sig = data["msg"], data["sig"]
           
      - Dest verifies msg's sig...
          
          origIdPk.verify(sig, msg)
          
      - Dest can now read the msg.
    """
    
    schannel: SecureChannel
    logInfoFn: Callable = lambda s: ...
    logErrFn: Callable = lambda s: ...
    
    @property
    def idSk(self): return self.schannel.identity.idSk
    
    @property
    def caCert(self): return self.schannel.identity.issuerCert

    
    async def handle(self, command: dict[str, Any]) -> str:
        includeSeen = command.get("all", False)
        uniqueOrigin = command.get("from")
        
        response = await self.schannel.request(
            {
                "type":         "getEnvelopes",
                "includeSeen":  includeSeen,
                "uniqueOrigin": uniqueOrigin
            }
        )
        if response.get("status") != "ok":
            return f"Failed getting envelopes. {response.get('message', 'Unknown reason.')}"

        envelopes = response.get("envelopes", [])
        messages = []
        
        for envelope in envelopes:
            try:
                origCert = decodeCert(envelope["originCert"])
                verifyCert(origCert, self.caCert)
                origIdPk = origCert.public_key()
                
                dataKey = asymDecrypt(self.idSk, envelope["dataKeyEnc"])
                data    = bson.decode(symDecrypt(dataKey, envelope["dataEnc"]))
                
                msg = data["msg"]
                sig = data["sig"]                 
                verifySig(origIdPk, sig, msg.encode("utf-8"))
                
                messages.append(f"[{envelope['origName']} at {envelope['timestamp']}]: {msg}")
            
            except Exception as e:
                messages.append(f"(invalid message from {envelope.get('origName','?')}: {e})")
        
        return messages if messages else ["No messages available."]


@dataclass(slots = True)
class CommandDispatcher:
    """
    Dispatches commands to the appropriate handler based on command type.
        
    """
    
    handlers: dict[str, CommandHandler]
    
    async def handle(self, command: dict[str, Any]) -> str:
        cmdType = command.get("type")
        handler = self.handlers.get(cmdType)
        
        if not handler:
            return f"Unknown command: {cmdType}"
        
        return await handler.handle(command)








@dataclass(slots = True)
class ClientSession:
    
    schannel:  SecureChannel
    ui:        UserInterface
    logInfoFn: Callable = lambda s: ...
    logErrFn:  Callable = lambda s: ...
    
    async def start(self):
        
        self.ui.display("Connected.")
        self.ui.displayHelp()
        
        try:
            dispatcher = CommandDispatcher(
                {
                    "write": WriteCommandHandler(
                        schannel =  self.schannel,
                        logInfoFn = self.logInfoFn,
                        logErrFn =  self.logErrFn,
                    ),
                    "read": ReadCommandHandler(
                        schannel =  self.schannel,
                        logInfoFn = self.logInfoFn,
                        logErrFn =  self.logErrFn,
                    ),
                }
            )
        
            while True:
                command = await self.ui.getCommand()
                if command is None:
                    break
                
                self.ui.display(await dispatcher.handle(command))

        except SecureChannelEmptyReadException:
            # peer disconnected.
            ...
        
        except Exception as e:
            self.logErrFn(f"Secure channel error: {e}")









async def main(host = "127.0.0.1", port = 8888, debugMode = False):

    logInfoFn = lambda s: logging.info(s)
    logErrFn  = lambda s: logging.error(s)

    identity: Identity = pki.promptIdentity(logInfoFn, logErrFn)
    
    if identity is None:
        logErrFn("Quitting...")
        return

    try:
        r, w = await asyncio.open_connection(host, port)
    
    except ConnectionRefusedError:
        logErrFn("Cannot connect to server. Make sure it's running.")
        return

    if not debugMode:
        logInfoFn = lambda s: ...
        logErrFn  = lambda s: ...
    
    channel  = BsonChannel(r, w, logFn = logInfoFn)
    schannel = SecureChannel(channel, identity, logInfoFn, logErrFn)
    session  = ClientSession(schannel, ReplUserInterface(), logInfoFn, logErrFn)
    
    try:
        await schannel.clientHandshake()
        await session.start()
    
    except SecureChannelHandshakeException as e:
        logErrFn(f"Handshake failed: {e}")
    
    except ConnectionError as e:
        logErrFn(f"Connection error: {e}")
        
    finally:
        await channel.close()
        logInfoFn("Connection closed.")



if __name__ == "__main__":
    
    logo = "\n".join(
        "╭──────────────────────────────────────────────────────────────╮ "
        "│                                                      ╭───────┴╮"    
        "│        .o.       oooo                                │ CLIENT │"    
        "│       .888.      `888                                ╰───────┬╯"    
        "│      .8^888.      888   .oooo.   oooo,d8b ooo. .oo.  .oo.    │ "
        "│     .8´ `888.     888  ´p  `88b  `888´^8P `888P^Y88bP^Y88b   │ "
        "│    .88ooo8888.    888   .oP^888   888      888   888   888   │ "
        "│   .8´     `888.   888  d8(  888   888      888   888   888   │ "
        "│  o88o     o8888o o888o `Y888^^8o d888b    o888o o888o o888o  │ "
        "│                                                              │ "
        "╰──────────────────────────────────────────────────────────────╯ "  
    )
    
    from sys import argv
    
    debugMode = len(argv) > 1 and argv[1] == "-d"
    print(logo)
    
    try:
        asyncio.run(main(debugMode = debugMode))
    
    except KeyboardInterrupt:
        logging.info("Client stopped.")