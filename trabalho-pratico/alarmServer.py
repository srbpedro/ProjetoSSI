# alarmServer.py

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol
from datetime import datetime
import datetime

from bsonChannel import BsonChannel
from domain import AccountManager, AccountManagerException, Envelope
from crypto import encodeCert, getCommonName, Identity
from secureChannel import SecureChannel, SecureChannelEmptyReadException, SecureChannelHandshakeException
import pki

logging.basicConfig(
    level =  logging.INFO,
    format = "%(asctime)s - %(levelname)s - %(message)s",
)




class RequestHandler(Protocol):
    async def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        ...
        
@dataclass(slots = True)
class GetCertRequestHandler:
    
    accountManager: AccountManager
    requesterName:  Any
    logInfoFn:      Callable = lambda s: ...
    logErrFn:       Callable = lambda s: ...

    async def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        
        accountName = request.get("account")
        account     = self.accountManager.getAccount(accountName)
        if not account:
            return {"status": "error", "message": f"Account '{accountName}' not found."}
        return {"status": "ok", "cert": encodeCert(account.cert)}


@dataclass(slots = True)
class PostEnvelopeRequestHandler:
    
    accountManager: AccountManager
    requesterName:  Any
    logInfoFn:      Callable = lambda s: ...
    logErrFn:       Callable = lambda s: ...

    async def handle(self, request: dict[str, Any]) -> dict[str, Any]:

        destName   = request.get("dest")
        dataEnc    = request.get("dataEnc")
        dataKeyEnc = request.get("dataKeyEnc")

        origName    = self.requesterName
        destAccount = self.accountManager.getAccount(destName)
        if destAccount is None:
            return {"status": "error", "message": f"Destination '{destName}' does not exist"}

        envelope = Envelope(
            nr         = destAccount.msgCount + 1,
            origName   = origName,
            destName   = destName,
            dataEnc    = dataEnc,
            dataKeyEnc = dataKeyEnc,
            timestamp  = datetime.datetime.now(datetime.timezone.utc),
            seen       = False
        )

        destAccount.inbox.append(envelope)
        destAccount.msgCount += 1
        self.logInfoFn(f"Envelope stored for {destName} from {origName}")
        return {"status": "ok"}


@dataclass(slots = True)
class GetEnvelopesRequestHandler:
    
    accountManager: AccountManager
    requesterName:  Any
    logInfoFn:      Callable = lambda s: ...
    logErrFn:       Callable = lambda s: ...
    
    async def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        
        includeSeen      = request.get("includeSeen", False)
        uniqueOriginName = request.get("uniqueOrigin", None)
        destName         = self.requesterName
        destAcc          = self.accountManager.getAccount(destName)

        if not destAcc:
            return {"status": "error", "message": f"Destination '{self.requesterName}' not found."}

        if uniqueOriginName is not None and self.accountManager.getAccount(uniqueOriginName) is None:
            return {"status": "error", "message": f"Origin '{uniqueOriginName}' not found."}

        envelopes = []
        for envelope in destAcc.inbox:
            
            if not includeSeen and envelope.seen:
                continue
            
            if uniqueOriginName is not None and envelope.origName != uniqueOriginName:
                continue
            
            # mark as seen
            envelope.seen = True
            
            # fetch origin account
            origAcc = self.accountManager.getAccount(envelope.origName)
            if not origAcc:
                continue # shouldn't happen
            
            envelopes.append(
                {
                    "nr":         envelope.nr,
                    "origName":   envelope.origName,
                    "dataEnc":    envelope.dataEnc,
                    "dataKeyEnc": envelope.dataKeyEnc,
                    "timestamp":  envelope.timestamp.strftime("%Y/%m/%d %H:%M:%S"),
                    "seen":       envelope.seen,
                    "originCert": encodeCert(origAcc.cert)
                }
            )
        
        return {"status": "ok", "envelopes": envelopes}


@dataclass(slots = True)
class RequestDispatcher:
    handlers: dict[str, RequestHandler]

    async def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        type    = request.get("type")
        handler = self.handlers.get(type)

        if not handler:
            return {"status": "error", "message": f"Unsupported request type '{type}'."}

        return await handler.handle(request)








@dataclass(slots = True)
class ServerSession:
    
    schannel:       SecureChannel
    accountManager: AccountManager
    logInfoFn:      Callable       = lambda s: ...
    logErrFn:       Callable       = lambda s: ...

    async def start(self):
        try:
            self.accountManager.signInOrRegister(self.schannel.peerCert)
            
            accountName = getCommonName(self.schannel.peerCert)
            self.logInfoFn(f"User '{accountName}' authenticated.")
            
            dispatcher = RequestDispatcher(
                {
                    "getCert": GetCertRequestHandler(
                        accountManager = self.accountManager,
                        requesterName =  accountName,
                        logInfoFn =      self.logInfoFn,
                        logErrFn =       self.logErrFn,
                    ),
                    "postEnvelope": PostEnvelopeRequestHandler(
                        accountManager = self.accountManager,
                        requesterName =  accountName,
                        logInfoFn =      self.logInfoFn,
                        logErrFn =       self.logErrFn,
                    ),
                    "getEnvelopes": GetEnvelopesRequestHandler(
                        accountManager = self.accountManager,
                        requesterName =  accountName,
                        logInfoFn =      self.logInfoFn,
                        logErrFn =       self.logErrFn,
                    ),
                }
            )
            
            while True:
                await self.schannel.send(
                    await dispatcher.handle(
                        await self.schannel.recv()
                    )
                )

        except SecureChannelEmptyReadException:
            # peer disconnected.
            ...
        
        except AccountManagerException:
            # bad credentials.
            ...
    
    
    
    


async def handleConnection(channel: BsonChannel, identity: Identity, accountManager: AccountManager):
    
    addr          = channel.writer.get_extra_info("peername")
    logInfoFn     = lambda s: logging.info(f"{addr} {s}")
    logErrFn      = lambda s: logging.error(f"{addr} {s}")
    channel.logFn = logInfoFn
    
    schannel = SecureChannel(channel, identity, logInfoFn, logErrFn)
    session  = ServerSession(schannel, accountManager)

    try:
        logInfoFn("Connection started.")
        await schannel.serverHandshake()
        await session.start()
        
    except SecureChannelHandshakeException as e:
        logErrFn(f"Handshake failed: {e}")
    
    except ConnectionError as e:
        logErrFn(f"Connection error: {e}")    

    finally:
        await channel.close()
        logInfoFn("Connection closed.")


async def main(host="127.0.0.1", port=8888):
    
    identity       = pki.loadIdentity(pki.SERVER_NAME)
    accountManager = AccountManager({})    
    
    onConnection = lambda r, w: handleConnection(BsonChannel(r, w), identity, accountManager)
    socketServer = await asyncio.start_server(onConnection, host, port)

    logging.info(f"Server listening on {socketServer.sockets[0].getsockname()}")

    async with socketServer:
        await socketServer.serve_forever()


if __name__ == "__main__":

    logo = "\n".join(
        "╭──────────────────────────────────────────────────────────────╮ " 
        "│                                                      ╭───────┴╮"    
        "│        .o.       oooo                                │ SERVER │"    
        "│       .888.      `888                                ╰───────┬╯"     
        "│      .8^888.      888   .oooo.   oooo,d8b ooo. .oo.  .oo.    │ " 
        "│     .8´ `888.     888  ´P  `88b  `888´^8P `888P^Y88bP^Y88b   │ " 
        "│    .88ooo8888.    888   .oP^888   888      888   888   888   │ " 
        "│   .8´     `888.   888  d8(  888   888      888   888   888   │ " 
        "│  o88o     o8888o o888o `Y888^^8o d888b    o888o o888o o888o  │ " 
        "│                                                              │ " 
        "╰──────────────────────────────────────────────────────────────╯ "   
    )

    pki.nukeInfrastructure()
    pki.setupInfrastructure()
    print(logo)
    
    try:
        asyncio.run(main())
        
    except KeyboardInterrupt:
        logging.info("Server stopped.")
    
    pki.nukeInfrastructure()