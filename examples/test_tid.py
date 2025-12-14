from conn_pyscard import BRIDGE_PYSCARD

from magic_tid import TID, TIDFileType
from utils import assert_success, assert_failure

hw_debug = False
fmcos_debug = True

def setup():
    hw_conn = BRIDGE_PYSCARD(reader_string="IFD-NFC 00 00", hw_debug=hw_debug)    
    
    uid = hw_conn.nfcFindCard()
    if uid == 'noCard':
        print('noCard!')
        return None

    ret = hw_conn.sendRaw('FFCA000000')
    if ret[-2:] != b'\x90\x00':
        print('getuid error!')
        return None
    uid = ret[:-2]

    print('uid: ' + uid.hex())

    ret = hw_conn.sendRaw('FFCA010000')
    if ret[-2:] != b'\x90\x00':
        print('getats error!')
        return None
    ats = ret[:-2]

    print('ats: ' + ats.hex())
    return hw_conn

def card_init(hw_conn):
    exam = TID(hw_conn=hw_conn, fmcos_debug=fmcos_debug)

    ret = exam.cmd_set_card()
    assert_success(exam, ret)

    ret = exam.cmd_set_uid(uid=b'\x11\x22\x33\x44')
    assert_success(exam, ret)

    ret = exam.cmd_set_internal_authenticate_response(b'\x41'*0x8)
    assert_success(exam, ret)

    ret = exam.cmd_erase_tid()
    assert_success(exam, ret)

    ret = exam.cmd_create_directory(file_id=0x3f00, file_space=0x6fff, app_id=0x02, df_name=b'1PAY.SYS.DDF01')
    assert_success(exam, ret)

    ret = exam.cmd_select('3f00')
    assert_success(exam, ret)

    ret = exam.cmd_create_keyfile(file_id=0x0, file_space=0x30, df_sid=0x0)
    assert_success(exam, ret)

    ret = exam.cmd_create_file(file_id=0x0001, file_type=TIDFileType.BinFile, sid=0x1, file_size=0x10)
    assert_success(exam, ret)
    
    ret = exam.cmd_update_binary(p1=0x0, p2=0x0, data=b'\x41'*0x10)
    assert_success(exam, ret)

    ret = exam.cmd_create_file(file_id=0x0002, file_type=TIDFileType.Record, sid=0x2, file_size=0x0210)
    assert_success(exam, ret)
    
    ret = exam.cmd_update_record(record_number=1, file_id=0x0000, data=b'\x42'*0x10, use_tlv=False)
    assert_success(exam, ret)

    ret = exam.cmd_update_record(record_number=2, file_id=0x0000, data=b'\x43'*0x10, use_tlv=False)
    assert_success(exam, ret)

    ret = exam.cmd_select('3f00')
    assert_success(exam, ret)

    ret = exam.cmd_create_directory(file_id=0x2000, file_space=0x6000, app_id=0x95, df_name=b'Test!')
    assert_success(exam, ret)

    ret = exam.cmd_select('2000')
    assert_success(exam, ret)

    ret = exam.cmd_create_keyfile(file_id=0x0, file_space=0x300, df_sid=0x95)
    assert_success(exam, ret)

    ret = exam.cmd_create_file(file_id=0x0010, file_type=TIDFileType.BinFile, sid=0x3, file_size=0x10)
    assert_success(exam, ret)
    
    ret = exam.cmd_update_binary(p1=0x0, p2=0x0, data=b'\x44'*0x10)
    assert_success(exam, ret)
    
    ret = exam.cmd_create_file(file_id=0x0020, file_type=TIDFileType.Record, sid=0x4, file_size=0x0210)
    assert_success(exam, ret)
    
    ret = exam.cmd_update_record(record_number=1, file_id=0x0, data=b'\x45'*0x10, use_tlv=False)
    assert_success(exam, ret)

    ret = exam.cmd_update_record(record_number=2, file_id=0x0, data=b'\x46'*0x10, use_tlv=False)
    assert_success(exam, ret)

    ret = exam.cmd_create_file(file_id=0x0030, file_type=TIDFileType.BinFile, sid=0x5, file_size=0x10)
    assert_success(exam, ret)

    ret = exam.cmd_update_binary(p1=0x0, p2=0x0, data=b'\x47'*0x10)
    assert_success(exam, ret)

def card_test(hw_conn):
    exam = TID(hw_conn=hw_conn, fmcos_debug=fmcos_debug)

    ret = exam.cmd_select('3f00')
    assert_success(exam, ret)

    ret = exam.cmd_select('0001')
    assert_success(exam, ret)

    ret = exam.cmd_read_binary(p1=0, p2=0, read_length=0x10)
    assert_success(exam, ret)

    ret = exam.cmd_select('3f00')
    assert_success(exam, ret)

    ret = exam.cmd_select('0002')
    assert_success(exam, ret)
    
    ret = exam.cmd_read_record(record_number=1, file_id=0x0, read_length=0, has_tlv=False)
    assert_success(exam, ret)

    ret = exam.cmd_read_record(record_number=2, file_id=0x0, read_length=0, has_tlv=False)
    assert_success(exam, ret)

    ret = exam.cmd_select('3f00')
    assert_success(exam, ret)

    ret = exam.cmd_select('2000')
    assert_success(exam, ret)

    ret = exam.cmd_select('0010')
    assert_success(exam, ret)

    ret = exam.cmd_read_binary(p1=0, p2=0, read_length=0x10)
    assert_success(exam, ret)

    ret = exam.cmd_select('3f00')
    assert_success(exam, ret)

    ret = exam.cmd_select('2000')
    assert_success(exam, ret)

    ret = exam.cmd_select('0020')
    assert_success(exam, ret)

    ret = exam.cmd_read_record(record_number=1, file_id=0x0, read_length=0, has_tlv=False)
    assert_success(exam, ret)

    ret = exam.cmd_read_record(record_number=2, file_id=0x0, read_length=0, has_tlv=False)
    assert_success(exam, ret)

    ret = exam.cmd_select('3f00')
    assert_success(exam, ret)

    ret = exam.cmd_select('2000')
    assert_success(exam, ret)

    ret = exam.cmd_select('0030')
    assert_success(exam, ret)

    ret = exam.cmd_read_binary(p1=0, p2=0, read_length=0x10)
    assert_success(exam, ret)

    ret = exam.cmd_update_binary(p1=0x0, p2=0x0, data=b'\x48'*0x10)
    assert_success(exam, ret)

    ret = exam.cmd_read_binary(p1=0, p2=0, read_length=0x10)
    assert_success(exam, ret)

if __name__ == '__main__':
    hw_conn = setup()
    if hw_conn:
        while (1):
            inp = input("> ")

            if len(inp) == 0:
                continue

            if inp == 'init':
                card_init(hw_conn)
            if inp == 'test':
                card_test(hw_conn)
