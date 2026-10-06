#!/usr/bin/env python3
"""NCPacker (libncgp.so) payload-layer recovery via full JNI emulation.

After the string layer was solved (scripts/ncgp_string_decrypt.py, corrected
key = xmmword_15FF20 || xmmword_1601D0), the remaining secret is the PAYLOAD
master key (state+4) used by sub_5C0D80 (name-folded CFB cryptor).

This script:
  1. loads libncgp.so under Chomper with libc stubs (see ncgp_emulate_strings),
  2. runs .init_array (best effort, per-ctor error recovery),
  3. installs a *real* JNIEnv/JavaVM mock (indexed vtable stubs -> Python
     dispatcher; objects are tagged pointers with a python-side registry),
     asset reads are served from apk/base_apk/assets/,
  4. calls JNI_OnLoad and logs RegisterNatives bindings (recovers the native
     NCGP.Init / NCGP.Load addresses),
  5. calls the native Init with a fake (Application, Context) pair,
  6. hooks sub_596328 (KDF) / sub_5C09C8 (index lookup) / sub_5C0D80 (payload
     cryptor) and logs {blob name, master key, name-folded key', IV} live,
  7. writes decrypted .dat payloads to unpacked/.

Usage:
  python3 ncgp_emulate_payloads.py
"""
import os
import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from ncgp_emulate_strings import LibcStubs, read_cpp_string  # noqa: E402

from chomper import Chomper
from chomper.const import ARCH_ARM64, MODE_ARM, OS_ANDROID
from chomper.exceptions import EmulatorCrashed
import unicorn.unicorn_const as uc
import unicorn.arm64_const as arm

SO = "/Users/leeksov/Desktop/researches/android-aion2-research/apk/libs/libncgp.so"
ASSETS = Path("/Users/leeksov/Desktop/researches/android-aion2-research/apk/base_apk/assets")
OUT = Path("/Users/leeksov/Desktop/researches/android-aion2-research/unpacked")
OUT.mkdir(exist_ok=True)

SUB_KDF = 0x596328
SUB_INDEX = 0x5C09C8
SUB_CRYPT = 0x5C0D80
SUB_FETCH = 0x5C07E0

# standard JNIEnv function table order (indices 4..)
JNI_NAMES = {
    4: "GetVersion", 5: "DefineClass", 6: "FindClass", 7: "FromReflectedMethod",
    8: "FromReflectedField", 9: "ToReflectedMethod", 10: "GetSuperclass",
    11: "IsAssignableFrom", 12: "ToReflectedField", 13: "Throw", 14: "ThrowNew",
    15: "ExceptionOccurred", 16: "ExceptionDescribe", 17: "ExceptionClear",
    18: "FatalError", 19: "PushLocalFrame", 20: "PopLocalFrame",
    21: "NewGlobalRef", 22: "DeleteGlobalRef", 23: "DeleteLocalRef",
    24: "IsSameObject", 25: "NewLocalRef", 26: "EnsureLocalCapacity",
    27: "AllocObject", 28: "NewObject", 29: "NewObjectV", 30: "NewObjectA",
    31: "GetObjectClass", 32: "IsInstanceOf", 33: "GetMethodID",
    34: "CallObjectMethod", 35: "CallObjectMethodV", 36: "CallObjectMethodA",
    37: "CallBooleanMethod", 38: "CallBooleanMethodV", 39: "CallBooleanMethodA",
    40: "CallByteMethod", 43: "CallCharMethod", 46: "CallShortMethod",
    49: "CallIntMethod", 50: "CallIntMethodV", 51: "CallIntMethodA",
    52: "CallLongMethod", 55: "CallFloatMethod", 58: "CallDoubleMethod",
    61: "CallVoidMethod", 62: "CallVoidMethodV", 63: "CallVoidMethodA",
    64: "CallNonvirtualObjectMethod", 73: "CallNonvirtualVoidMethod",
    74: "GetFieldID", 75: "GetObjectField", 76: "GetBooleanField",
    77: "GetByteField", 78: "GetCharField", 79: "GetShortField",
    80: "GetIntField", 81: "GetLongField", 82: "GetFloatField",
    83: "GetDoubleField", 84: "SetObjectField", 85: "SetBooleanField",
    92: "GetStaticMethodID", 93: "CallStaticObjectMethod",
    94: "CallStaticObjectMethodV", 95: "CallStaticObjectMethodA",
    96: "CallStaticBooleanMethod", 99: "CallStaticByteMethod",
    102: "CallStaticCharMethod", 105: "CallStaticShortMethod",
    108: "CallStaticIntMethod", 111: "CallStaticLongMethod",
    114: "CallStaticFloatMethod", 117: "CallStaticDoubleMethod",
    120: "CallStaticVoidMethod", 121: "CallStaticVoidMethodV",
    122: "CallStaticVoidMethodA", 123: "GetStaticFieldID",
    124: "GetStaticObjectField", 133: "NewString", 134: "GetStringLength",
    135: "GetStringChars", 136: "ReleaseStringChars", 137: "NewStringUTF",
    138: "GetStringUTFLength", 139: "GetStringUTFChars",
    140: "ReleaseStringUTFChars", 141: "GetArrayLength",
    142: "NewObjectArray", 143: "GetObjectArrayElement",
    144: "SetObjectArrayElement", 145: "NewBooleanArray", 146: "NewByteArray",
    147: "NewCharArray", 148: "NewShortArray", 149: "NewIntArray",
    150: "NewLongArray", 151: "NewFloatArray", 152: "NewDoubleArray",
    153: "GetBooleanArrayElements", 154: "GetByteArrayElements",
    155: "GetCharArrayElements", 163: "ReleaseBooleanArrayElements",
    164: "ReleaseByteArrayElements", 165: "ReleaseCharArrayElements",
    173: "GetBooleanArrayRegion", 174: "GetByteArrayRegion",
    175: "GetCharArrayRegion", 181: "SetBooleanArrayRegion",
    182: "SetByteArrayRegion", 183: "SetCharArrayRegion",
    185: "GetStringRegion", 187: "GetStringUTFRegion",
    188: "GetPrimitiveArrayCritical", 189: "ReleasePrimitiveArrayCritical",
    190: "GetStringCritical", 191: "ReleaseStringCritical",
    192: "NewWeakGlobalRef", 193: "DeleteWeakGlobalRef", 194: "ExceptionCheck",
    195: "NewDirectByteBuffer", 196: "GetDirectBufferAddress",
    197: "GetDirectBufferCapacity", 198: "GetObjectRefType", 199: "GetModule",
}


class JniMock:
    """Tagged-pointer object model + indexed JNIEnv/JavaVM vtables."""

    def __init__(self, emu, stubs, asset_root):
        self.emu = emu
        self.uc = emu.uc
        self.stubs = stubs
        self.asset_root = asset_root
        self.reg = {}          # address -> dict(kind, class/name/data/fields)
        self.counter = [0xE0000000]
        self.jni_env = None
        self.java_vm = None
        self.log_jni = os.environ.get("NC_JNI_LOG")
        self.register_natives = []   # (class, name, sig, fnptr)
        self.streams = {}            # jobject addr -> open file

    # -- tagged object helpers ---------------------------------------------
    def _tag(self, kind, **kw):
        addr = self.counter[0]
        self.counter[0] += 0x20
        self.reg[addr] = dict(kind=kind, **kw)
        return addr

    def obj(self, class_name="java/lang/Object"):
        return self._tag("object", cls=class_name, fields={})

    def clazz(self, name):
        return self._tag("class", name=name)

    def method(self, cls, name, sig):
        return self._tag("method", cls=cls, name=name, sig=sig)

    def field(self, cls, name, sig):
        return self._tag("field", cls=cls, name=name, sig=sig)

    def jstr(self, s: bytes):
        buf = self.emu.create_buffer(len(s) + 1)
        self.uc.mem_write(buf, s + b"\0")
        return self._tag("string", data=s, buf=buf)

    def bytearray(self, data: bytes):
        n = len(data)
        buf = self.emu.create_buffer(8 + n + 16)
        self.uc.mem_write(buf, n.to_bytes(4, "little") + b"\0" * 4)
        self.uc.mem_write(buf + 8, data)
        return self._tag("bytearray", data=bytearray(data), buf=buf + 8,
                         len=n, lenaddr=buf)

    def _cstr(self, addr):
        if not addr:
            return b""
        out = bytearray()
        while True:
            b = self.uc.mem_read(addr, 1)[0]
            if b == 0:
                break
            out.append(b)
            addr += 1
        return bytes(out)

    def _name_of(self, addr):
        o = self.reg.get(addr)
        return o.get("name") if o else None

    # -- vtable plumbing ----------------------------------------------------
    def _make_vtable(self, count, handler, base_idx=0):
        vt = self.emu.create_buffer(8 * count)
        for i in range(count):
            stub = self.emu.create_buffer(8)
            idx = base_idx + i
            def _h(_uc, _a, _s, _u, _idx=idx, _handler=handler):
                _handler(_idx)
            self.emu.add_hook(stub, _h)
            self.emu.write_pointer(vt + 8 * i, stub)
        return vt

    def setup(self):
        # JNIEnv* -> [0]=vtable ptr
        self.jni_env = self.emu.create_buffer(8)
        env_vt = self._make_vtable(232, self._jni_dispatch)
        self.emu.write_pointer(self.jni_env, env_vt)
        # JavaVM* -> [0]=vtable ptr ; GetEnv must return our JNIEnv
        self.java_vm = self.emu.create_buffer(8)
        vm_vt = self._make_vtable(8, self._vm_dispatch)
        self.emu.write_pointer(self.java_vm, vm_vt)
        return self.java_vm, self.jni_env

    def _ret(self, v=0):
        self.emu.set_retval(v & 0xFFFFFFFFFFFFFFFF)
        self.uc.reg_write(arm.UC_ARM64_REG_PC, self.uc.reg_read(arm.UC_ARM64_REG_LR))

    def _arg(self, n):
        return self.uc.reg_read(arm.UC_ARM64_REG_X0 + n)

    # -- JavaVM --------------------------------------------------------------
    def _vm_dispatch(self, idx):
        # X0=JavaVM*, X1=JNIEnv**, X2=version
        if idx == 5:  # GetEnv
            out = self._arg(1)
            self.emu.write_pointer(out, self.jni_env)
            if self.log_jni:
                print(f"  [JNI] JavaVM.GetEnv -> {self.jni_env:#x}")
            self._ret(0)
        elif idx == 0:
            self._ret(0)
        else:
            if self.log_jni:
                print(f"  [JNI] JavaVM[{idx}] (unhandled)")
            self._ret(0)

    # -- JNIEnv ---------------------------------------------------------------
    def _jni_dispatch(self, idx):
        name = JNI_NAMES.get(idx, f"idx{idx}")
        if self.log_jni:
            print(f"  [JNI] {name} args="
                  f"{self._arg(1):#x},{self._arg(2):#x},{self._arg(3):#x},"
                  f"{self._arg(4):#x},{self._arg(5):#x}")
        fn = getattr(self, "j_" + name, None)
        if fn is None:
            if self.log_jni:
                print(f"  [JNI] {name} (unhandled) args="
                      f"{self._arg(1):#x},{self._arg(2):#x},{self._arg(3):#x}")
            self._ret(0)
            return
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            print(f"  [JNI] {name} raised {type(e).__name__}: {e}")
            self._ret(0)

    def j_GetVersion(self):
        self._ret(0x10008)

    def j_FindClass(self):
        nm = self._cstr(self._arg(1)).replace(b".", b"/").decode("utf-8", "replace")
        if self.log_jni:
            print(f"  [JNI] FindClass({nm})")
        self._ret(self.clazz(nm))

    def j_GetSuperclass(self):
        self._ret(0)

    def j_IsAssignableFrom(self):
        self._ret(1)

    def j_GetMethodID(self):
        cls, nm, sig = self._arg(1), self._cstr(self._arg(2)), self._cstr(self._arg(3))
        cn = (self.reg.get(cls) or {}).get("name", "?")
        if self.log_jni:
            print(f"  [JNI] GetMethodID({cn}.{nm.decode()}{sig.decode()})")
        self._ret(self.method(cn, nm.decode("utf-8", "replace"),
                              sig.decode("utf-8", "replace")))

    def j_GetStaticMethodID(self):
        self.j_GetMethodID()

    def j_GetFieldID(self):
        cls, nm, sig = self._arg(1), self._cstr(self._arg(2)), self._cstr(self._arg(3))
        cn = (self.reg.get(cls) or {}).get("name", "?")
        self._ret(self.field(cn, nm.decode("utf-8", "replace"),
                             sig.decode("utf-8", "replace")))

    def j_GetStaticFieldID(self):
        self.j_GetFieldID()

    def j_RegisterNatives(self):
        cls, methods, n = self._arg(1), self._arg(2), self._arg(3)
        cn = (self.reg.get(cls) or {}).get("name", "?")
        for i in range(n):
            e = methods + 24 * i
            nm = self._cstr(int.from_bytes(self.uc.mem_read(e, 8), "little"))
            sig = self._cstr(int.from_bytes(self.uc.mem_read(e + 8, 8), "little"))
            fp = int.from_bytes(self.uc.mem_read(e + 16, 8), "little")
            self.register_natives.append((cn, nm.decode(), sig.decode(), fp))
            print(f"  [RegisterNatives] {cn}.{nm.decode()}{sig.decode()} = {fp:#x}")
        self._ret(0)

    def j_NewStringUTF(self):
        s = self._cstr(self._arg(1))
        if self.log_jni:
            print(f"  [JNI] NewStringUTF({s!r})")
        self._ret(self.jstr(s))

    def j_GetStringUTFChars(self):
        o = self.reg.get(self._arg(1)) or {}
        self._ret(o.get("buf", 0))

    def j_ReleaseStringUTFChars(self):
        self._ret(0)

    def j_GetStringUTFLength(self):
        o = self.reg.get(self._arg(1)) or {}
        self._ret(len(o.get("data", b"")))

    def j_NewByteArray(self):
        self._ret(self.bytearray(b""))

    def j_NewObjectArray(self):
        n, cls = self._arg(1), self._arg(2)
        arr = [0] * n
        self._ret(self._tag("objarray", cls=(self.reg.get(cls) or {}).get("name"),
                            arr=arr))

    def j_SetObjectArrayElement(self):
        arr, i, v = self._arg(1), self._arg(2), self._arg(3)
        self.reg[arr]["arr"][i] = v
        self._ret(0)

    def j_GetObjectArrayElement(self):
        arr, i = self._arg(1), self._arg(2)
        self._ret(self.reg[arr]["arr"][i])

    def j_GetArrayLength(self):
        o = self.reg.get(self._arg(1)) or {}
        self._ret(o.get("len", len(o.get("arr", []))))

    def j_GetByteArrayElements(self):
        o = self.reg.get(self._arg(1)) or {}
        self._ret(o.get("buf", 0))

    def j_ReleaseByteArrayElements(self):
        self._ret(0)

    def j_GetPrimitiveArrayCritical(self):
        o = self.reg.get(self._arg(1)) or {}
        self._ret(o.get("buf", 0))

    def j_ReleasePrimitiveArrayCritical(self):
        self._ret(0)

    def j_SetByteArrayRegion(self):
        arr, start, n, src = self._arg(1), self._arg(2), self._arg(3), self._arg(4)
        o = self.reg.get(arr) or {}
        data = bytes(self.uc.mem_read(src, n))
        o["data"][start:start + n] = data
        self.uc.mem_write(o["buf"] + start, data)
        self._ret(0)

    def j_GetByteArrayRegion(self):
        arr, start, n, dst = self._arg(1), self._arg(2), self._arg(3), self._arg(4)
        o = self.reg.get(arr) or {}
        self.uc.mem_write(dst, bytes(o.get("data", b"")[start:start + n]))
        self._ret(0)

    def j_NewDirectByteBuffer(self):
        addr, cap = self._arg(1), self._arg(2)
        self._ret(self._tag("bytebuffer", buf=addr, len=cap))

    def j_GetDirectBufferAddress(self):
        o = self.reg.get(self._arg(1)) or {}
        self._ret(o.get("buf", 0))

    def j_GetDirectBufferCapacity(self):
        o = self.reg.get(self._arg(1)) or {}
        self._ret(o.get("len", 0))

    def j_GetObjectClass(self):
        o = self.reg.get(self._arg(1)) or {}
        self._ret(self.clazz(o.get("cls", "java/lang/Object")))

    def j_IsInstanceOf(self):
        self._ret(1)

    # -- method calls ---------------------------------------------------------
    def _call_method(self):
        obj, mid = self._arg(1), self._arg(2)
        m = self.reg.get(mid) or {}
        o = self.reg.get(obj) or {}
        name, cls = m.get("name", "?"), o.get("cls", "?")
        return obj, o, m, name, cls

    def _open_asset(self, name: str):
        # map resource name to file under assets/
        rel = name.lstrip("/")
        for cand in (self.asset_root / rel, self.asset_root / "ncgp" / rel,
                     self.asset_root / rel.replace("ncgp/", "")):
            if cand.exists():
                return open(cand, "rb")
        print(f"  [JNI] !! asset not found: {name}")
        return None

    def j_CallObjectMethod(self):
        obj, o, m, name, cls = self._call_method()
        if self.log_jni:
            print(f"  [JNI] CallObjectMethod {cls}.{name}")
        if name == "getClassLoader":
            self._ret(self.obj("java/lang/ClassLoader"))
        elif name in ("getResourceAsStream", "open"):
            nm = self._cstr(self._arg(3))
            f = self._open_asset(nm.decode("utf-8", "replace"))
            if f is None:
                self._ret(0)
                return
            so = self.obj("java/io/InputStream")
            self.streams[so] = f
            self._ret(so)
        elif name in ("read",):
            so = obj
            f = self.streams.get(so)
            if f is None:
                self._ret(-1)
                return
            # read(byte[]) or read(byte[], off, len)
            sig = m.get("sig", "")
            arr = self._arg(3)
            if "[B" in sig and self._arg(4) is not None and sig.startswith("([BII)"):
                off, ln = self._arg(4), self._arg(5)
            else:
                off, ln = 0, (self.reg.get(arr) or {}).get("len", 0)
            data = f.read(ln)
            bo = self.reg.get(arr) or {}
            bo["data"][off:off + len(data)] = data
            self.uc.mem_write(bo.get("buf", 0) + off, data)
            self._ret(len(data))
        elif name in ("toByteArray",):
            self._ret(self.bytearray(bytes(o.get("data", b""))))
        elif name in ("getAssets",):
            self._ret(self.obj("android/content/res/AssetManager"))
        elif name in ("getApplicationContext", "getApplication", "getBaseContext"):
            self._ret(obj)
        elif name in ("getClass",):
            self._ret(self.clazz(o.get("cls", "java/lang/Object")))
        elif name in ("getName",):
            self._ret(self.jstr(o.get("cls", "java/lang/Object").encode()))
        elif name in ("available",):
            f = self.streams.get(obj)
            self._ret(0 if f is None else max(0, f.seek(0, 2) - f.tell()))
            if f:
                f.seek(0, 0)
        else:
            self._ret(self.obj(f"fake/{cls}.{name}"))

    j_CallObjectMethodV = j_CallObjectMethod
    j_CallObjectMethodA = j_CallObjectMethod

    def j_CallIntMethod(self):
        obj, o, m, name, cls = self._call_method()
        if name in ("read",):
            self.j_CallObjectMethod()
            return
        if name in ("available",):
            f = self.streams.get(obj)
            if f:
                cur = f.tell()
                f.seek(0, 2)
                end = f.tell()
                f.seek(cur, 0)
                self._ret(end - cur)
                return
        if self.log_jni:
            print(f"  [JNI] CallIntMethod {cls}.{name} -> 0")
        self._ret(0)

    j_CallIntMethodV = j_CallIntMethod
    j_CallIntMethodA = j_CallIntMethod

    def j_CallBooleanMethod(self):
        obj, o, m, name, cls = self._call_method()
        if name in ("exists",):
            self._ret(1)
            return
        self._ret(1)

    j_CallBooleanMethodV = j_CallBooleanMethod
    j_CallBooleanMethodA = j_CallBooleanMethod

    def j_CallVoidMethod(self):
        self._ret(0)

    j_CallVoidMethodV = j_CallVoidMethod
    j_CallVoidMethodA = j_CallVoidMethod

    def j_CallStaticObjectMethod(self):
        mid = self._arg(2)
        m = self.reg.get(mid) or {}
        name = m.get("name", "?")
        if self.log_jni:
            print(f"  [JNI] CallStaticObjectMethod {m.get('cls','?')}.{name}")
        if name in ("forName",):
            nm = self._cstr(self._arg(3))
            self._ret(self.clazz(nm.decode("utf-8", "replace").replace(".", "/")))
        else:
            self._ret(self.obj(f"static/{name}"))

    j_CallStaticObjectMethodV = j_CallStaticObjectMethod
    j_CallStaticObjectMethodA = j_CallStaticObjectMethod

    def j_CallStaticIntMethod(self):
        self._ret(0)

    j_CallStaticIntMethodV = j_CallStaticIntMethod
    j_CallStaticIntMethodA = j_CallStaticIntMethod

    def j_CallStaticVoidMethod(self):
        self._ret(0)

    j_CallStaticVoidMethodV = j_CallStaticVoidMethod
    j_CallStaticVoidMethodA = j_CallStaticVoidMethod

    def j_CallStaticBooleanMethod(self):
        self._ret(1)

    j_CallStaticBooleanMethodV = j_CallStaticBooleanMethod
    j_CallStaticBooleanMethodA = j_CallStaticBooleanMethod

    def j_GetObjectField(self):
        obj, fid = self._arg(1), self._arg(2)
        o = self.reg.get(obj) or {}
        f = self.reg.get(fid) or {}
        key = f.get("name", "?")
        val = o.setdefault("fields", {}).get(key)
        if val is None:
            val = self.obj(f"field/{o.get('cls','?')}.{key}")
            o["fields"][key] = val
        self._ret(val)

    def j_SetObjectField(self):
        obj, fid, val = self._arg(1), self._arg(2), self._arg(3)
        o = self.reg.get(obj) or {}
        f = self.reg.get(fid) or {}
        o.setdefault("fields", {})[f.get("name", "?")] = val
        self._ret(0)

    def j_GetIntField(self):
        self._ret(0)

    def j_SetIntField(self):
        self._ret(0)

    def j_GetBooleanField(self):
        self._ret(0)

    def j_GetStaticObjectField(self):
        self._ret(self.obj("static/field"))

    def j_NewObject(self):
        cls = self._arg(1)
        cn = (self.reg.get(cls) or {}).get("name", "java/lang/Object")
        self._ret(self.obj(cn))

    j_NewObjectV = j_NewObject
    j_NewObjectA = j_NewObject
    j_AllocObject = j_NewObject

    def j_ThrowNew(self):
        self._ret(0)

    def j_ExceptionCheck(self):
        self._ret(0)

    def j_PushLocalFrame(self):
        self._ret(0)

    def j_PopLocalFrame(self):
        self._ret(self._arg(1))


def main():
    rootfs = Path("/tmp/ncgp_rootfs")
    pid = 1337
    emu = Chomper(arch=ARCH_ARM64, mode=MODE_ARM, os_type=OS_ANDROID,
                  rootfs_path=str(rootfs))
    emu.android_os._pid = pid
    emu.android_os._tid = pid
    stubs = LibcStubs(emu)
    orig_missing = emu.missing_symbol_required_callback

    def missing(uc_, addr, size, user_data):
        name = user_data["symbol_name"]
        lr = uc_.reg_read(arm.UC_ARM64_REG_LR)
        if os.environ.get("NC_IMPORT_LOG"):
            print(f"  [import] {name} lr={lr:#x}")
        try:
            stubs.dispatch(name)(uc_, addr, size, user_data)
        except AttributeError:
            orig_missing(uc_, addr, size, user_data)

    emu.missing_symbol_required_callback = staticmethod(missing).__func__

    # load libc++_shared first so libncgp's imports (_Znwm, locale facets,
    # __cxa_guard_*, std::string...) resolve to the real implementations.
    LIBCPP = str(Path(__file__).parent / "rootfs" / "libc++_shared.so")
    if Path(LIBCPP).exists() and os.environ.get('NC_LIBCPP'):
        print("loading libc++_shared.so ...")
        emu.load_module(LIBCPP, exec_init_array=False, exec_objc_init=False)
        for fn in emu.modules[-1].init_array:
            try:
                emu.call_address(fn)
            except Exception as e:  # noqa: BLE001
                print(f"  libc++ init {fn:#x} stopped: {type(e).__name__}: {e}")

    module = emu.load_module(SO, exec_init_array=False, exec_objc_init=False)
    base = module.base
    print(f"module base {base:#x}")

    # ---- linker synthesis: module registry for dl_iterate_phdr/dladdr/dlsym
    import lief as _lief

    def build_modreg(path, modbase):
        b = _lief.parse(path)
        segs = [s for s in b.segments if s.type == _lief.ELF.Segment.TYPE.LOAD]
        end = modbase + max(s.virtual_address + s.virtual_size for s in segs)
        ehdr = emu.read_bytes(modbase, 64)
        e_phoff = int.from_bytes(ehdr[32:40], "little")
        e_phnum = int.from_bytes(ehdr[56:58], "little")
        import os as _os
        name = b"/data/app/com.ncsoft.aion2/lib/arm64/" + _os.path.basename(path).encode()
        name_ptr = emu.create_buffer(len(name) + 1)
        emu.uc.mem_write(name_ptr, name + b"\0")
        exports = {}
        try:
            for s in b.dynamic_symbols:
                if s.value and s.name:
                    exports.setdefault(s.name, modbase + s.value)
        except Exception:  # noqa: BLE001
            pass
        return dict(base=modbase, end=end, name_ptr=name_ptr,
                    phdr_ptr=modbase + e_phoff, phnum=e_phnum, exports=exports)

    stubs.mods = []
    for m in emu.modules:
        if m.path and m.path.endswith(".so") and __import__('os').path.exists(m.path):
            stubs.mods.append(build_modreg(m.path, m.base))
            print(f"modreg: {m.path} base={m.base:#x} end={stubs.mods[-1]['end']:#x} "
                  f"phnum={stubs.mods[-1]['phnum']} exports={len(stubs.mods[-1]['exports'])}")

    jni = JniMock(emu, stubs, ASSETS)
    java_vm, jni_env = jni.setup()

    # ---- crypto hooks ------------------------------------------------------
    kdf_log = []
    crypt_log = []

    def hook_kdf(uc_, addr, size, ud):
        key = bytes(uc_.mem_read(uc_.reg_read(arm.UC_ARM64_REG_X0), 32))
        kdf_log.append(key)
        print(f"  [KDF] key={key.hex()}")

    def hook_crypt(uc_, addr, size, ud):
        state = uc_.reg_read(arm.UC_ARM64_REG_X0)
        namep = uc_.reg_read(arm.UC_ARM64_REG_X1)
        datap = uc_.reg_read(arm.UC_ARM64_REG_X2)
        ln = uc_.reg_read(arm.UC_ARM64_REG_X3)
        dire = uc_.reg_read(arm.UC_ARM64_REG_W4)
        name = jni._cstr(namep) if namep else b"<null>"
        master = bytes(uc_.mem_read(state + 4, 32)) if state else b""
        sel = int.from_bytes(uc_.mem_read(state, 4), "little") if state else 0
        iv = master[sel % 26: sel % 26 + 16] if master else b""
        print(f"  [CRYPT] name={name!r} len={ln} dir={dire} state={state:#x}")
        print(f"          master={master.hex()} sel={sel} iv={iv.hex()}")
        crypt_log.append(dict(name=name.decode("utf-8", "replace"), len=ln,
                              dir=dire, master=master.hex(), sel=sel, iv=iv.hex()))

    emu.add_hook(base + SUB_KDF, hook_kdf)
    emu.add_hook(base + SUB_CRYPT, hook_crypt)

    # fake in-ELF symbol resolution (hook-target provider): the real one
    # parses an ELF symtab of a runtime module we don't have; the payload
    # path does not depend on hook targets, so make it succeed with stubs.
    def _fake_fn(uc_):
        stubs._ret(0)
    fake_fp = emu.create_buffer(8)
    emu.add_hook(fake_fp, _fake_fn)

    def fake_bee20(uc_, addr, size, ud):
        a1 = uc_.reg_read(arm.UC_ARM64_REG_X0)
        if a1:
            emu.write_u8(a1 + 40, 1)
        stubs._ret(1)

    def fake_bef84(uc_, addr, size, ud):
        a3 = uc_.reg_read(arm.UC_ARM64_REG_X2)
        if a3:
            uc_.mem_write(a3, b"\x01")
            emu.write_pointer(a3 + 32, fake_fp)
            emu.write_u64(a3 + 40, 8)
        stubs._ret(1)

    if os.environ.get('NC_FAKE_RESOLVE'):
        emu.add_hook(base + 0x5BEE20, fake_bee20)
        emu.add_hook(base + 0x5BEF84, fake_bef84)

    sdtor_calls = []

    def hook_sdtor(uc_, addr, size, ud):
        x0 = uc_.reg_read(arm.UC_ARM64_REG_X0)
        lr = uc_.reg_read(arm.UC_ARM64_REG_LR)
        sdtor_calls.append((x0, lr))
        if len(sdtor_calls) > 2000:
            sdtor_calls.pop(0)
        if x0 == 0:
            # null libc++ string dtor is a no-op (zeroed object = empty short
            # string); skip the call instead of crashing
            uc_.reg_write(arm.UC_ARM64_REG_PC, lr)

    emu.add_hook(base + 0x58FCCC, hook_sdtor)

    # init 0x340DA8 hidden block at 0x342834 does `str x28,[x1,#0x6800]`.
    # 0x6800 = 26624 = ctx+26624 (monitor-callback field per §8) -> x1 must be
    # the engine ctx (static .bss global at 0x203d000). It arrives 0 because the
    # hook-install resolution failed upstream; supply it.
    def fix_342834(uc_, addr, size, ud):
        x1 = uc_.reg_read(arm.UC_ARM64_REG_X1)
        x28 = uc_.reg_read(arm.UC_ARM64_REG_X28)
        print(f"  [fix_342834] x1={x1:#x} x28={x28:#x}")
        if x1 < 0x10000 or x1 >> 44 != base >> 44:
            uc_.reg_write(arm.UC_ARM64_REG_X1, base + 0x203D000)
            print(f"    forcing x1=ctx {base+0x203D000:#x}")

    if os.environ.get('NC_FIX_342834'):
        emu.add_hook(base + 0x342834, fix_342834)

    # ---- run init_array (best effort) --------------------------------------
    # watch writes to JNI_OnLoad's code page: the exported entry at 0x34824c is
    # booby-trapped (its first BL lands on an always-crashing block), so some
    # init must rewrite it before ART calls it.
    code_writes = []

    def watch_code(uc_, access, address, size, value, _user):
        pc = uc_.reg_read(arm.UC_ARM64_REG_PC)
        code_writes.append((pc - base, address - base, size))

    emu.uc.hook_add(uc.UC_HOOK_MEM_WRITE, watch_code,
                    begin=base, end=base + 0x5D1FC0)
    # also watch the engine-ctx pointer global qword_203D028 (.bss)
    ctxp_writes = []

    def watch_ctxp(uc_, access, address, size, value, _user):
        pc = uc_.reg_read(arm.UC_ARM64_REG_PC)
        ctxp_writes.append((pc - base, value))

    emu.uc.hook_add(uc.UC_HOOK_MEM_WRITE, watch_ctxp,
                    begin=base + 0x203D028, end=base + 0x203D030)

    # Lane A: watch the whole engine ctx for the master-key write (ctx+4)
    ctx_writes = []

    def watch_ctx(uc_, access, address, size, value, _user):
        pc = uc_.reg_read(arm.UC_ARM64_REG_PC)
        data = bytes(uc_.mem_read(address, size)) if size <= 32 else b""
        ctx_writes.append((pc - base, address - base, size, data))

    emu.uc.hook_add(uc.UC_HOOK_MEM_WRITE, watch_ctx,
                    begin=base + 0x203D000, end=base + 0x203D400)

    SKIP_INITS = set()
    if os.environ.get("NC_SKIP_HOOK_INITS"):
        SKIP_INITS = {base + 0x340DA8, base + 0x31C524}  # anti-hook install
    for fn in module.init_array:
        if fn in SKIP_INITS:
            print(f"--- skipping init {fn-base:#x} (hook installer) ---")
            continue
        print(f"--- init {fn-base:#x} ---")
        tbuf = []

        def tcb(uc_, addr, size, ud, _b=tbuf):
            if base <= addr < base + 0x5D1FC0:
                _b.append(addr - base)
            if len(_b) > 600:
                _b.pop(0)

        ht = emu.uc.hook_add(uc.UC_HOOK_CODE, tcb)
        try:
            emu.call_address(fn)
        except Exception as e:  # noqa: BLE001
            print(f"    stopped: {type(e).__name__}: {e}")
            print("    last trace:", " ".join(hex(p) for p in tbuf[-40:]))
        finally:
            emu.uc.hook_del(ht)

    print("code-page writes during init:")
    for pc, a, sz in code_writes[:40]:
        print(f"  pc={pc:#x} wrote {sz}B at {a:#x}")
    print("qword_203D028 (engine ctx ptr) writes:")
    for pc, val in ctxp_writes[:20]:
        print(f"  pc={pc:#x} value={val:#x}")
    print(f"=== ctx writes: {len(ctx_writes)} ===")
    for pc, a, sz, data in ctx_writes[:120]:
        print(f"  pc={pc:#x} ctx+{a:#x} sz={sz} {data.hex()}")
    # flag any write touching ctx+4..ctx+36 (the master-key slot)
    print("=== master-key slot (ctx+4..+36) writes ===")
    for pc, a, sz, data in ctx_writes:
        if a < 0x24 + 4 and a + sz > 4:
            print(f"  *** pc={pc:#x} ctx+{a:#x} sz={sz} {data.hex()}")
    print("qword_203D028 now:", hex(emu.read_pointer(base + 0x203D028)))
    print("JNI_OnLoad first bytes now:",
          emu.read_bytes(base + 0x34824c, 16).hex())

    # ---- JNI_OnLoad ----------------------------------------------------------
    print("--- JNI_OnLoad ---")
    trace_buf = []

    def trace_cb(uc_, addr, size, ud):
        if base <= addr < base + 0x5D1FC0:
            trace_buf.append(addr - base)
        if len(trace_buf) > 60000:
            trace_buf.pop(0)

    h_trace = emu.uc.hook_add(uc.UC_HOOK_CODE, trace_cb)

    # manual call: chomper zeroes FP per call and flattened epilogues pop
    # zeroed LRs from our scratch frame -> RET to 0. Intercept PC==0 and
    # redirect to the stop address (treat as return).
    stop_buf = emu.create_buffer(8)

    def rescue_pc0(uc_, addr, size, ud):
        uc_.reg_write(arm.UC_ARM64_REG_PC, stop_buf)

    h_pc0 = emu.uc.hook_add(uc.UC_HOOK_CODE, rescue_pc0, begin=0, end=0)

    # JNI_OnLoad's real body expects X24 = engine ctx (static .bss global at
    # 0x203d000; on device the init-patched entry sets it up). Supply it.
    ctx_base = base + 0x203D000
    x24_done = []

    def set_x24(uc_, addr, size, ud):
        if not x24_done:
            x24_done.append(1)
            uc_.reg_write(arm.UC_ARM64_REG_X24, ctx_base)
            scratch = emu.create_buffer(0x400)
            uc_.mem_write(scratch, bytes(0x400))
            # pre-fill as libc++ SHORT std::string with the app files dir so
            # sub_340180's string::at(size-1) doesn't throw on an empty string
            appdir = b"/data/user/0/com.ncsoft.aion2"
            uc_.mem_write(scratch, bytes([len(appdir) << 1]) + appdir)
            uc_.reg_write(arm.UC_ARM64_REG_X8, scratch)
            uc_.reg_write(arm.UC_ARM64_REG_X19, scratch)
            uc_.reg_write(arm.UC_ARM64_REG_X29, scratch + 0x200)
            print(f"  [x24] = {ctx_base:#x}, x8/x19 scratch = {scratch:#x}")

    emu.add_hook(base + 0x348250, set_x24)

    # sub_340180 (asset path builder) receives its out-std::string via x8;
    # flattened callers pass 0 when a ctx field is uninitialized -> give it a
    # scratch buffer.
    def rescue_340180(uc_, addr, size, ud):
        x8 = uc_.reg_read(arm.UC_ARM64_REG_X8)
        if x8 < 0x10000 or x8 >> 44 != base >> 44:
            buf = emu.create_buffer(256)
            uc_.mem_write(buf, bytes(256))
            uc_.reg_write(arm.UC_ARM64_REG_X8, buf)
            print(f"  [rescue 340180] x8 {x8:#x} -> {buf:#x}")

    emu.add_hook(base + 0x340180, rescue_340180)

    def log_348260(uc_, addr, size, ud):
        x8 = uc_.reg_read(arm.UC_ARM64_REG_X8)
        x19 = uc_.reg_read(arm.UC_ARM64_REG_X19)
        x24 = uc_.reg_read(arm.UC_ARM64_REG_X24)
        x0 = uc_.reg_read(arm.UC_ARM64_REG_X0)
        x1 = uc_.reg_read(arm.UC_ARM64_REG_X1)
        try:
            c218 = int.from_bytes(uc_.mem_read(x24 + 0x218, 8), "little")
            c20 = int.from_bytes(uc_.mem_read(x24 + 0x20, 8), "little")
        except Exception:  # noqa: BLE001
            c218 = c20 = -1
        print(f"  [348260] x0={x0:#x} x1={x1:#x} x8={x8:#x} x19={x19:#x} "
              f"x24={x24:#x} [ctx+218]={c218:#x} [ctx+20]={c20:#x}")

    emu.add_hook(base + 0x348260, log_348260)

    def hook_terminate(uc_, addr, size, ud):
        lr = uc_.reg_read(arm.UC_ARM64_REG_LR)
        print(f"  [std::terminate] called from lr={lr:#x} [{lr-base:#x}]")

    emu.add_hook(base + 0x573628, hook_terminate)

    def hook_verbose_abort(uc_, addr, size, ud):
        x0 = uc_.reg_read(arm.UC_ARM64_REG_X0)
        msg = b""
        try:
            while len(msg) < 200:
                c = uc_.mem_read(x0 + len(msg), 1)[0]
                if c == 0:
                    break
                msg += bytes([c])
        except Exception:  # noqa: BLE001
            pass
        print(f"  [verbose_abort] {msg.decode('utf-8','replace')}")

    emu.add_hook(base + 0x573D10, hook_verbose_abort)

    def hook_term2(uc_, addr, size, ud):
        lr = uc_.reg_read(arm.UC_ARM64_REG_LR)
        print(f"  [std::terminate() wrapper] called from lr={lr:#x} [{lr-base:#x}]")

    emu.add_hook(base + 0x5735E4, hook_term2)

    ret_log = []

    def hook_ret_34029c(uc_, addr, size, ud):
        lr = uc_.reg_read(arm.UC_ARM64_REG_LR)
        ret_log.append(lr)
        if len(ret_log) > 20:
            ret_log.pop(0)

    emu.add_hook(base + 0x34029C, hook_ret_34029c)

    def hook_throw(uc_, addr, size, ud):
        x0 = uc_.reg_read(arm.UC_ARM64_REG_X0)
        lr = uc_.reg_read(arm.UC_ARM64_REG_LR)
        words = []
        try:
            for i in range(8):
                words.append(int.from_bytes(uc_.mem_read(x0 + 8*i, 8), "little"))
        except Exception:  # noqa: BLE001
            pass
        # libc++abi __cxa_exception: typeinfo at +16, object at +128ish
        tname = b""
        try:
            tinfo = words[2]
            nm = int.from_bytes(uc_.mem_read(tinfo + 8, 8), "little")
            while len(tname) < 120:
                c = uc_.mem_read(nm + len(tname), 1)[0]
                if c == 0: break
                tname += bytes([c])
        except Exception:  # noqa: BLE001
            pass
        msg = b""
        try:
            p = words[1]
            while len(msg) < 200:
                c = uc_.mem_read(p + len(msg), 1)[0]
                if c == 0: break
                msg += bytes([c])
        except Exception:  # noqa: BLE001
            pass
        print(f"  [__cxa_throw] obj={x0:#x} lr={lr:#x} [{lr-base:#x}] "
              f"type={tname.decode('utf-8','replace')} msg={msg.decode('utf-8','replace')!r}")

    emu.add_hook(base + 0x58DDA8, hook_throw)
    try:
        # the exported entry (0x34824c) starts with a booby-trapped BL into an
        # always-crashing block; the real body begins at 0x348250 (the loader
        # neuters the BL on device before ART calls it).
        # sub_30D50C init order: sub_31005C -> sub_33720C -> JNI_OnLoad
        ctxb = base + 0x203D000
        emu.write_pointer(ctxb + 0x5C18, java_vm)   # ctx+23576 = JavaVM*
        emu.write_pointer(ctxb + 0x28, 0x10008)     # JNI version return slot
        for fn, a1, a2, tag in ((base + 0x31005C, 0, 0, "sub_31005C"),
                                (base + 0x33720C, 0, 0, "sub_33720C")):
            print(f"--- {tag} ---")
            emu.uc.reg_write(arm.UC_ARM64_REG_X24, ctxb)
            emu.uc.reg_write(arm.UC_ARM64_REG_X16, ctxb)
            emu.uc.reg_write(arm.UC_ARM64_REG_X12, 0)
            try:
                r = emu.call_address(fn, a1, a2)
                print(f"{tag} -> {r:#x}")
            except Exception as e:  # noqa: BLE001
                print(f"{tag} stopped: {type(e).__name__}: {e}")
        emu.uc.reg_write(arm.UC_ARM64_REG_X0, java_vm)
        emu.uc.reg_write(arm.UC_ARM64_REG_LR, stop_buf)
        # pre-seed the frame slots that skipped-prologue epilogues pop
        sp = emu.uc.reg_read(arm.UC_ARM64_REG_SP)
        scratch2 = emu.create_buffer(0x400)
        emu.uc.mem_write(sp + 0x40, scratch2.to_bytes(8, "little"))      # x29
        emu.uc.mem_write(sp + 0x48, (base + 0x348264).to_bytes(8, "little"))  # x30 -> JNI_OnLoad cont.
        emu.uc.mem_write(sp + 0x50, ctx_base.to_bytes(8, "little"))      # x24 stays ctx
        emu.uc.mem_write(sp + 0x58, scratch2.to_bytes(8, "little"))      # x23
        emu.uc.mem_write(sp + 0x60, scratch2.to_bytes(8, "little"))      # x21/22
        emu.uc.mem_write(sp + 0x68, scratch2.to_bytes(8, "little"))
        emu.uc.mem_write(sp + 0x70, scratch2.to_bytes(8, "little"))      # x19/20
        emu.uc.mem_write(sp + 0x78, scratch2.to_bytes(8, "little"))
        emu.uc.emu_start(base + 0x348250, stop_buf)
        r = emu.get_retval()
        print(f"JNI_OnLoad -> {r:#x}")
    except Exception as e:  # noqa: BLE001
        print(f"JNI_OnLoad stopped: {type(e).__name__}: {e}")
        print("  sub_340180 RET LRs:", [hex(x) for x in ret_log])
        import re as _re
        print("last sub_58FCCC (string dtor) calls: x0, lr")
        for x0, lr in sdtor_calls[-12:]:
            print(f"  x0={x0:#x} lr={lr:#x} [{lr-base:#x}]")
        print("last trace (offsets):")
        tail = trace_buf[-120:]
        # collapse runs
        out = []
        for pc in tail:
            if out and out[-1][0] == pc:
                out[-1][1] += 1
            else:
                out.append([pc, 1])
        print(" ".join(f"{hex(p)}{'*'+str(c) if c>1 else ''}" for p, c in out))
    finally:
        emu.uc.hook_del(h_trace)
        emu.uc.hook_del(h_pc0)

    # ---- call native Init/Load ----------------------------------------------
    inits = [x for x in jni.register_natives if x[1] == "Init"]
    loads = [x for x in jni.register_natives if x[1] == "Load"]
    app = jni.obj("android/app/Application")
    ctx = jni.obj("android/app/ContextImpl")
    params = jni._tag("objarray", cls="java/lang/Object", arr=[app, ctx])
    for cn, nm, sig, fp in inits + loads:
        print(f"--- calling native {nm} ({cn}{sig}) @ {fp:#x} ---")
        try:
            r = emu.call_address(fp, jni_env, app, params)
            print(f"{nm} -> {r:#x}")
        except Exception as e:  # noqa: BLE001
            print(f"{nm} stopped: {type(e).__name__}: {e}")

    # ---- summary -------------------------------------------------------------
    print("\n=== KDF keys seen ===")
    for k in kdf_log:
        print("  ", k.hex())
    print(f"\n=== payload crypts: {len(crypt_log)} ===")
    (OUT / "crypt_log.json").write_text(json.dumps(crypt_log, indent=2))

    uniq = {c["master"] for c in crypt_log if c["master"]}
    if uniq:
        print("master keys:", uniq)


if __name__ == "__main__":
    main()
