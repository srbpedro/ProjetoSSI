# userInterface.py

from abc import ABC, abstractmethod
import asyncio
import shlex
import sys

class UserInterface(ABC):
    @abstractmethod
    async def getCommand(self) -> dict | None:
        ...

    @abstractmethod
    def display(self, txt: str | list[str]):
        ...
    
    @abstractmethod
    def displayHelp(self):
        ...



class ReplUserInterface(UserInterface):
    
    async def getCommand(self) -> dict | None:
        
        cmd = None
        while (cmd is None):
            
            try:
                line = await asyncio.get_running_loop().run_in_executor(None, sys.stdin.readline)
                if not line:
                    raise EOFError
                
            except (EOFError, KeyboardInterrupt):
                return None

            line = line.strip()
            if not line:
                continue
            
            parts = shlex.split(line)
            if not parts:
                continue
            
            match (parts[0].lower()):
                case "write":
                    cmd = self.parseWriteCommand(parts)
                case "read":
                    cmd = self.parseReadCommand(parts)
                case "help":
                    self.displayHelp()
                case _:
                    self.displayHelp()
            
        return cmd
    
    
    
    def parseWriteCommand(self, parts: list[str]) -> dict | None:
        """
            write to <user> <msg>
            
        """
        
        if len(parts) < 4 or parts[1].lower() != "to":
            self.displayHelp()
            return None
        
        # extract destination and msg.
        # msg starts at parts[3], could be multiple parts if not quoted
        dest = parts[2]
        msg  = " ".join(parts[3:])
        
        if not dest or not msg:
            self.displayHelp()
            return None
        
        return {
            "type": "write",
            "msg":  msg,
            "dest": dest
        }
    
    
    
    def parseReadCommand(self, parts: list[str]) -> dict | None:
        """
            read [all] [from <user>]
            
        """
        
        i = 1
        cmd = {
            "type": "read",
            "all": False,
            "from": None,
        }
        
        while i < len(parts):
        
            if parts[i] == "all":
                cmd["all"] = True

            elif parts[i] == "from" and i+1 < len(parts):
                cmd["from"] = parts[i+1]
                i += 1

            else:
                self.displayHelp()
                return None
            
            i += 1
        
        return cmd
    
    
    
    def display(self, txt: str | list[str]):
        print("\n".join(txt) if isinstance(txt, list) else txt)
    
    
    def displayHelp(self):
        print("\n".join([
            "Commands:",
            "   write to <user> \"<msg>\"",
            "   read [all] [from <user>]",
            "",
        ]))