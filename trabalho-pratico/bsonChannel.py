# bsonChannel.py

import asyncio
from typing import Any, Callable, Optional
import bson
from dataclasses import dataclass

class BsonStreamException(Exception):
    """
        Raised when framing or BSON decoding fails.
    
    """
    
class BsonStreamEmptyReadException(BsonStreamException):
    """
        Raised when BSON length prefix reading fails.
        Most likely there's nothing to read at all.
    
    """

class BsonStream:
    """
        Encapsulates reading and writing length-prefixed
        BSON messages over an asyncio stream.
    
    """

    @staticmethod
    def encode(document: dict) -> bytes:
        """
            Return the BSON bytes (already length-prefixed).
        
        """
        
        return bson.encode(document)



    @staticmethod
    def decode(raw: bytes) -> dict:
        """
            Decode raw BSON bytes into a dict.
        
        """
        
        return bson.decode(raw)
    
    
    
    @staticmethod
    async def read(reader: asyncio.StreamReader) -> dict:
        """
            Read a length-prefixed BSON document from the reader.
        
        """
        
        try:
            rawLength = await reader.readexactly(4)
        
        except asyncio.IncompleteReadError:
            raise BsonStreamEmptyReadException("Nothing to read.")

        length = int.from_bytes(rawLength, 'little')
        if length <= 4:
            # minimum valid BSON: int32(4) + '\x00' terminator
            raise BsonStreamException(f"Invalid BSON length: {length}")

        remaining = length - 4
        try:
            rawRest = await reader.readexactly(remaining)
        
        except asyncio.IncompleteReadError:
            raise BsonStreamException("Connection closed while reading BSON body.")

        docBytes = rawLength + rawRest
        try:
            return bson.decode(docBytes)
        
        except Exception as e:
            raise BsonStreamException(f"BSON decode error: {e}") from e



    @staticmethod
    def write(writer: asyncio.StreamWriter, doc: dict) -> None:
        """
            Write a length-prefixed BSON message immediately (non-blocking write).
            The caller must drain when appropriate.
        """
        
        data = bson.encode(doc)
        writer.write(data)
        
        
        
        
@dataclass(slots = True)
class BsonChannel():
    
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    logFn:  Optional[Callable] = lambda str: ...    

    @staticmethod
    def logFormat(doc: dict, maxLen: int = 10) -> str:
        """
            Format a dict for logging, truncating long string/bytes values.

        """

        def trunc(value: Any) -> Any:
            
            return {
            
                # bytes: lambda x: x[:maxLen] + b'...' if len(x) > maxLen else x,
                bytes: lambda x: f"0x{x.hex()[:maxLen]}" + ("..." if len(x) > maxLen else ""),
                str:   lambda x: x[:maxLen] + '...'  if len(x) > maxLen else x,
                dict:  lambda x: {k: trunc(v) for k, v in x.items()},
                list:  lambda x: [trunc(item) for item in x],
            
            }.get(type(value), lambda x: x)(value)

        return str({ k: trunc(v) for k, v in doc.items() })
    
    
    
    async def recv(self) -> dict:
        """
            Awaits receival of data.
            
        """
        
        doc = await BsonStream.read(self.reader)
        self.logFn(f"🡖 {BsonChannel.logFormat(doc)}")        
        return doc
    
    
    
    async def send(self, doc: dict):
        """
            Sends data.
        
        """
        
        BsonStream.write(self.writer, doc)
        await self.writer.drain()
        self.logFn(f"🡕 {BsonChannel.logFormat(doc)}")

    
    async def request(self, doc: dict) -> dict:
        """
            Sends data and then awaits response.

        """
        
        await self.send(doc)
        return await self.recv()
    
    
    
    async def close(self):
    
        if self.writer: 
            self.writer.close()
            await self.writer.wait_closed()
