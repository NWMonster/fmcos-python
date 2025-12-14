import sys
import struct
from fmcos import FMCOS, Protection
from enum import IntEnum
from utils import bytes_to_hexstr

# Optional color support .. `pip install ansicolors`
try:
    from colors import color  # type: ignore
except ModuleNotFoundError:
    def color(s, fg=None):
        _ = fg
        return str(s)

class TIDFSType(IntEnum):
    MF = 0x0,
    DF = 0x1,
    EF = 0x2,

class TIDFileType(IntEnum):
    BinFile = 0x0,
    Record = 0x1,
    Keyfile = 0x1e,

class TID(FMCOS):
    def __init__(self, hw_conn, fmcos_debug):
        super().__init__(hw_conn, fmcos_debug)
    
    def cmd_set_uid(self, uid):
        """Set magic tag's UID."""
        if self.fmcos_debug: print(f"[{color('+', fg='green')}] Calling : {sys._getframe(0).f_code.co_name}")

        if len(uid) != 4:
            raise ValueError("Invalid UID size, only 4 bytes accepted")

        cla = 0x00
        ins = 0x85
        p1 = 0
        p2 = 0

        ret  = self.sendCommand(cla=cla, ins=ins, p1=p1, p2=p2, Data=uid)
        if self.fmcos_debug:
            print(f"[{color('=', fg='yellow')}] SET_UID => {bytes_to_hexstr(ret)}\n")
        return ret

    def cmd_set_internal_authenticate_response(self, response):
        """ Set internal authenticate response."""
        if self.fmcos_debug: print(f"[{color('+', fg='green')}] Calling : {sys._getframe(0).f_code.co_name}")

        if len(response) > 240:
            raise ValueError("response MAX length can only be 240")
        
        cla = 0x00
        ins = 0x21
        p1 = 0
        p2 = 0

        ret  = self.sendCommand(cla=cla, ins=ins, p1=p1, p2=p2, Data=response)
        if self.fmcos_debug:
            print(f"[{color('=', fg='yellow')}] SET_INTERNAL_AUTHENTICATE_RESPONSE => {bytes_to_hexstr(ret)}\n")
        return ret

    def cmd_erase_tid(self):
        """ERASE TID command."""
        if self.fmcos_debug: print(f"[{color('+', fg='green')}] Calling : {sys._getframe(0).f_code.co_name}")

        cla = 0xe0
        ins = 0xec
        p1 = 0
        p2 = 0
        le = 0
           
        ret = self.sendCommand(cla=cla,ins=ins,p1=p1,p2=p2,le=le)
        if self.fmcos_debug:
            print(f"[{color('=', fg='yellow')}] ERASE_TID => {bytes_to_hexstr(ret)}\n")
        return ret

    def cmd_set_card(self, config=bytes.fromhex('\
                00 90 80 EC FF ED 00 FF   FF 00 00 00 00 00 00 00\
                00 00 00 00 00 00 99 AA   BB CC DD EE FF 00 08 74\
                11 00 02 5A 54 40 BD\
                ')):
        """Set TID card."""
        if self.fmcos_debug: print(f"[{color('+', fg='green')}] Calling : {sys._getframe(0).f_code.co_name}")

        cla = 0x00
        ins = 0xef
        p1 = 0
        p2 = 0
        
        ret = self.sendCommand(cla=cla,ins=ins,p1=p1,p2=p2,Data=config)
        if self.fmcos_debug:
            print(f"[{color('=', fg='yellow')}] SET_CARD => {bytes_to_hexstr(ret)}\n")
        return ret
    
    def cmd_create_directory(self, file_id, file_space, app_id, df_name):
        """CREATE FILE for MF/DF directory objects."""
        if self.fmcos_debug: print(f"[{color('+', fg='green')}] Calling : {sys._getframe(0).f_code.co_name}")

        if len(df_name) > 16 or len(df_name) < 5:
            raise ValueError("df_name length can be 5-16")
        
        is_mf = False
        if file_id == 0x3f00:
            is_mf = True

        cla = 0x80
        ins = 0xe0
        if is_mf:
            p1 = TIDFSType.MF.value
        else:
            p1 = TIDFSType.DF.value
        p2 = 0

        data = b""
        data += struct.pack(">H", file_id)
        data += struct.pack(">H", file_space)
        if is_mf:
            data += b"\xf0\xf0"
        else:
            data += b"\xc0\xf0"
        data += app_id.to_bytes()
        if is_mf:
            data += b"\x01\x00"
        else:
            data += b"\x01\xff"
        data += df_name

        ret = self.sendCommand(cla=cla,ins=ins,p1=p1,p2=p2,Data=data)
        if self.fmcos_debug:
            print(f"[{color('=', fg='yellow')}] CREATE_DIRECTORY => {bytes_to_hexstr(ret)}\n")
        return ret

    def cmd_create_keyfile(self, file_id, file_space, df_sid):
        """CREATE KEYFILE with space and permissions."""
        if self.fmcos_debug: print(f"[{color('+', fg='green')}] Calling : {sys._getframe(0).f_code.co_name}")

        cla = 0x80
        ins = 0xe0
        p1 = TIDFSType.EF.value
        p2 = 0

        data = b""
        data += TIDFileType.Keyfile.value.to_bytes()
        data += struct.pack(">H", file_id)
        data += struct.pack(">H", file_space)
        data += b"\xff\xff" #Not used parameters
        data += df_sid.to_bytes()
        data += b'\x30\x00\x00' #Not used parameters

        ret = self.sendCommand(cla=cla,ins=ins,p1=p1,p2=p2,Data=data)
        if self.fmcos_debug:
            print(f"[{color('=', fg='yellow')}] CREATE_KEYFILE => {bytes_to_hexstr(ret)}\n")
        return ret
    
    def cmd_create_file(self, file_id, file_type, file_size, sid):
        """CREATE BINARY/RECORD files with optional protection flags."""
        if self.fmcos_debug: print(f"[{color('+', fg='green')}] Calling : {sys._getframe(0).f_code.co_name}({file_type.name})")

        cla = 0x80
        ins = 0xe0
        p1 = TIDFSType.EF.value
        p2 = 0

        data = b""
        data += file_type.to_bytes()
        data += struct.pack(">H", file_id)
        data += struct.pack(">H", file_size)
        data += b"\xf0\xf0" #Not used parameters
        data += sid.to_bytes()
        data += b"\x00\xff\x00" #Not used parameters

        ret = self.sendCommand(cla=cla,ins=ins,p1=p1,p2=p2,Data=data)
        if self.fmcos_debug:
            print(f"[{color('=', fg='yellow')}] CREATE_FILE => {bytes_to_hexstr(ret)}\n")
        return ret