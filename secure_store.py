"""Windows DPAPI per-user encryption; no external crypto dependencies, no plaintext secrets on disk."""
import ctypes, os

class DATA_BLOB(ctypes.Structure):
    _fields_ = [('cbData', ctypes.c_ulong), ('pbData', ctypes.POINTER(ctypes.c_byte))]

def _blob(b):
    arr=(ctypes.c_byte*len(b)).from_buffer_copy(b)
    return DATA_BLOB(len(b), ctypes.cast(arr, ctypes.POINTER(ctypes.c_byte))),arr

def _crypt(data, decrypt=False):
    if os.name!='nt':
        raise RuntimeError('Защита секретов требует Windows DPAPI. Операция отменена.')
    inp,guard=_blob(bytes(data));out=DATA_BLOB()
    crypt32=ctypes.windll.crypt32
    fn=crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    ctypes.set_last_error(0)
    if decrypt:
        ok=fn(ctypes.byref(inp),None,None,None,None,1,ctypes.byref(out))
    else:
        ok=fn(ctypes.byref(inp),'WalletTg Studio',None,None,None,1,ctypes.byref(out))
    if not ok:raise OSError('Windows DPAPI не смог зашифровать/расшифровать секрет')
    try:return ctypes.string_at(out.pbData,out.cbData)
    finally:ctypes.windll.kernel32.LocalFree(out.pbData)

def encrypt(hex_entropy):
    raw=bytes.fromhex(hex_entropy)
    if len(raw)!=16:raise ValueError('Expected BIP39 128-bit entropy')
    return _crypt(raw).hex()

def decrypt(enc_hex):
    raw=_crypt(bytes.fromhex(enc_hex),True)
    if len(raw)!=16:raise ValueError('DPAPI value invalid')
    return raw.hex()

def encrypt_raw(hex_seed):
    """DPAPI for the 32-byte raw Ed25519 seed used by the test tab."""
    raw=bytes.fromhex(hex_seed)
    if len(raw)!=32:raise ValueError('Expected 32-byte Ed25519 seed')
    return _crypt(raw).hex()

def decrypt_raw(enc_hex):
    raw=_crypt(bytes.fromhex(enc_hex),True)
    if len(raw)!=32:raise ValueError('DPAPI value invalid')
    return raw.hex()
