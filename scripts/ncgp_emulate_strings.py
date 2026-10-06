#!/usr/bin/env python3
"""NCPacker (libncgp.so) init_array emulation with memory-write watch.

HISTORY: written to test the hypothesis that .init_array self-decrypts the
0x15F000-0x1E6C06 string/key region in place. RESULT (2026-10-05): hypothesis
REFUTED -- zero writes to the region were observed during the whole init_array,
and the "garbage plaintext" mystery was instead resolved by correcting the key
layout: the string key is file[0x15FF20:+16] + file[0x1601D0:+16] (16 bytes
from EACH site), not 32 contiguous bytes at 0x15FF20. See §4 of
analysis/libncgp_loader.md. The script remains useful as an init-emulation
workbench (libc stubs, write-watch, sub_5998B4 decrypt tracing).

This script loads libncgp.so with Chomper/Unicorn:
  1. stubs all unresolved imports (malloc/memcpy/pthread/...) with a
     libc-semantics dispatcher patched into Chomper's missing-symbol hook,
  2. logs every write into the string/key region during .init_array,
  3. snapshots the post-init region image to artifacts/,
  4. reads decrypted globals (unk_425A480 etc. filled by the ctors),
  5. emulates sub_5998B4 / sub_5978D4 on blobs from the *runtime* image.

Usage:
  python3 ncgp_emulate_strings.py init          # emulate init, dump anchors
  python3 ncgp_emulate_strings.py dec <off> [n] # decrypt blob (runtime image)
  python3 ncgp_emulate_strings.py scan          # scan runtime region for ascii
  python3 ncgp_emulate_strings.py diff          # only report region rewrites
"""
import sys
import re
import os
import logging
from pathlib import Path

from chomper import Chomper
from chomper.const import ARCH_ARM64, MODE_ARM, OS_ANDROID
import unicorn.unicorn_const as uc
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2

SO = "/Users/leeksov/Desktop/researches/android-aion2-research/apk/libs/libncgp.so"
ART = Path("/Users/leeksov/Desktop/researches/android-aion2-research/artifacts")
ART.mkdir(exist_ok=True)

REGION_LO = 0x15F000
REGION_HI = 0x1E6C06          # encrypted strings + key + IV + mask table
REGION_SZ = REGION_HI - REGION_LO

GLOBALS = {
    0x425A088: "unk_425A088 (sub_31FE90)",
    0x425A0A0: "unk_425A0A0 (sub_31FE90)",
    0x425A0B8: "unk_425A0B8 (sub_31FE90)",
    0x425A480: "unk_425A480 (sub_3252B4, NCGPDexLoader class name?)",
}

SUB_5998B4 = 0x5998B4         # (out_string, vector<uint8_t>*)
SUB_599968 = 0x599968         # (in, len, flag=1, out)
SUB_KDF = 0x596328            # (key, len, ctx)
SUB_CBC_DEC = 0x5978D4        # (out, in, len, iv, ctx)


# --------------------------------------------------------------------------
# libc stub dispatcher (patched over Chomper's missing-symbol hook)
# --------------------------------------------------------------------------
class LibcStubs:
    def __init__(self, emu):
        self.emu = emu
        self.uc = emu.uc
        self.heap_top = [0xD0000000]
        self.at_exit = []
        self.created_threads = []
        self.log = []

    def _alloc(self, size):
        return self.emu.create_buffer(max(int(size), 1))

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

    def _ret(self, v=0):
        self.emu.set_retval(v & 0xFFFFFFFFFFFFFFFF)
        import unicorn.arm64_const as a
        self.uc.reg_write(a.UC_ARM64_REG_PC, self.uc.reg_read(a.UC_ARM64_REG_LR))

    def dispatch(self, name):
        return getattr(self, "h_" + name.replace(".", "_").replace("-", "_"),
                       self.h_default)

    def h_default(self, uc_, addr, size, user_data):
        # unhandled import: log once, return 0
        if user_data["symbol_name"] not in self.log:
            self.log.append(user_data["symbol_name"])
            print(f"  [stub] unhandled import: {user_data['symbol_name']}")
        self._ret(0)

    # -- memory / strings ---------------------------------------------------
    def h_malloc(self, uc_, addr, size, ud):
        self._ret(self._alloc(uc_.reg_read(UC_ARM64_REG_X0)))

    h__Znwm = h_malloc          # operator new
    h__Znam = h_malloc          # operator new[]
    h_memalign = h_malloc
    h_posix_memalign = h_malloc

    def h_calloc(self, uc_, addr, size, ud):
        n, sz = uc_.reg_read(UC_ARM64_REG_X0), uc_.reg_read(UC_ARM64_REG_X1)
        p = self._alloc(n * sz)
        uc_.mem_write(p, bytes(n * sz))
        self._ret(p)

    def h_realloc(self, uc_, addr, size, ud):
        old, sz = uc_.reg_read(UC_ARM64_REG_X0), uc_.reg_read(UC_ARM64_REG_X1)
        p = self._alloc(sz)
        if old:
            uc_.mem_write(p, bytes(uc_.mem_read(old, min(sz, 0x1000))))
        self._ret(p)

    def h_free(self, uc_, addr, size, ud):
        self._ret(0)

    h__ZdlPv = h_free           # operator delete
    h__ZdaPv = h_free           # operator delete[]

    def h_memcpy(self, uc_, addr, size, ud):
        d, s, n = (uc_.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        uc_.mem_write(d, bytes(uc_.mem_read(s, n)))
        self._ret(d)

    h__Znam = h_malloc          # operator new[] (kept for clarity)

    def h_memmove(self, uc_, addr, size, ud):
        self.h_memcpy(uc_, addr, size, ud)

    def h_memset(self, uc_, addr, size, ud):
        d, c, n = (uc_.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        uc_.mem_write(d, bytes([c & 0xFF]) * n)
        self._ret(d)

    def h_memcmp(self, uc_, addr, size, ud):
        a1, a2, n = (uc_.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        b1, b2 = uc_.mem_read(a1, n), uc_.mem_read(a2, n)
        self._ret(0 if b1 == b2 else (1 if b1 > b2 else -1))

    def h_strlen(self, uc_, addr, size, ud):
        self._ret(len(self._cstr(uc_.reg_read(UC_ARM64_REG_X0))))

    def h_strnlen(self, uc_, addr, size, ud):
        s = self._cstr(uc_.reg_read(UC_ARM64_REG_X0))
        self._ret(min(len(s), uc_.reg_read(UC_ARM64_REG_X1)))

    def h_strcmp(self, uc_, addr, size, ud):
        a, b = (self._cstr(uc_.reg_read(r)) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1))
        self._ret(0 if a == b else 1)

    def h_strncmp(self, uc_, addr, size, ud):
        a, b = (self._cstr(uc_.reg_read(r)) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1))
        n = uc_.reg_read(UC_ARM64_REG_X2)
        a, b = a[:n], b[:n]
        self._ret(0 if a == b else 1)

    def h_strcpy(self, uc_, addr, size, ud):
        d, s = uc_.reg_read(UC_ARM64_REG_X0), self._cstr(uc_.reg_read(UC_ARM64_REG_X1))
        uc_.mem_write(d, s + b"\0")
        self._ret(d)

    def h_strncpy(self, uc_, addr, size, ud):
        d = uc_.reg_read(UC_ARM64_REG_X0)
        s = self._cstr(uc_.reg_read(UC_ARM64_REG_X1))
        n = uc_.reg_read(UC_ARM64_REG_X2)
        uc_.mem_write(d, (s + b"\0" * n)[:n])
        self._ret(d)

    def h_strdup(self, uc_, addr, size, ud):
        s = self._cstr(uc_.reg_read(UC_ARM64_REG_X0))
        p = self._alloc(len(s) + 1)
        uc_.mem_write(p, s + b"\0")
        self._ret(p)

    def h_strndup(self, uc_, addr, size, ud):
        s = self._cstr(uc_.reg_read(UC_ARM64_REG_X0))[: uc_.reg_read(UC_ARM64_REG_X1)]
        p = self._alloc(len(s) + 1)
        uc_.mem_write(p, s + b"\0")
        self._ret(p)

    def h_strchr(self, uc_, addr, size, ud):
        s, c = uc_.reg_read(UC_ARM64_REG_X0), uc_.reg_read(UC_ARM64_REG_X1) & 0xFF
        data = self._cstr(s)
        i = data.find(bytes([c]))
        self._ret(s + i if i >= 0 else 0)

    def h_strrchr(self, uc_, addr, size, ud):
        s, c = uc_.reg_read(UC_ARM64_REG_X0), uc_.reg_read(UC_ARM64_REG_X1) & 0xFF
        data = self._cstr(s)
        i = data.rfind(bytes([c]))
        self._ret(s + i if i >= 0 else 0)

    def h_strstr(self, uc_, addr, size, ud):
        h, n = (self._cstr(uc_.reg_read(r)) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1))
        i = h.find(n)
        self._ret(uc_.reg_read(UC_ARM64_REG_X0) + i if i >= 0 else 0)

    # -- stdio / fs ---------------------------------------------------------
    def h_snprintf(self, uc_, addr, size, ud):
        # minimal: write NUL
        d = uc_.reg_read(UC_ARM64_REG_X0)
        uc_.mem_write(d, b"\0")
        self._ret(0)

    h_vsnprintf = h_snprintf
    h_sprintf = h_snprintf
    h_vsnprintf = h_snprintf

    def h_fopen(self, uc_, addr, size, ud):
        self._ret(0)

    h_fopen64 = h_fopen
    h_fdopen = h_fopen

    def h_fclose(self, uc_, addr, size, ud):
        self._ret(0)

    def h_open(self, uc_, addr, size, ud):
        # serve /dev/(u)random so std::random_device doesn't throw
        import os as _os
        if not hasattr(self, "_fake_fds"):
            self._fake_fds = {}
            self._next_fd = [1000]
        p = self._cstr(uc_.reg_read(UC_ARM64_REG_X0))
        if b"random" in p:
            fd = self._next_fd[0]
            self._next_fd[0] += 1
            self._fake_fds[fd] = [_os.urandom(8192), 0]
            self._ret(fd)
            return
        self._ret(-1)

    h_open64 = h_open
    h___open = h_open
    h_creat = h_open
    h_access = h_open
    h_unlink = h_open
    h_mkdir = h_open
    h_rmdir = h_open
    h_remove = h_open
    h_fstat = h_open
    h_stat = h_open
    h_lstat = h_open
    h_fstat64 = h_open
    h_stat64 = h_open
    h_readlink = h_open
    h_realpath = h_open

    def h_close(self, uc_, addr, size, ud):
        self._ret(0)

    def h_read(self, uc_, addr, size, ud):
        import unicorn.arm64_const as a
        fd = uc_.reg_read(a.UC_ARM64_REG_X0)
        buf = uc_.reg_read(a.UC_ARM64_REG_X1)
        n = uc_.reg_read(a.UC_ARM64_REG_X2)
        fds = getattr(self, "_fake_fds", {})
        if fd in fds:
            data, pos = fds[fd]
            chunk = data[pos:pos + n]
            fds[fd][1] = pos + len(chunk)
            uc_.mem_write(buf, chunk)
            self._ret(len(chunk))
            return
        self._ret(0)

    def h_write(self, uc_, addr, size, ud):
        self._ret(uc_.reg_read(UC_ARM64_REG_X2))

    def h_opendir(self, uc_, addr, size, ud):
        self._ret(0)

    h_fdopendir = h_opendir

    def h_readdir(self, uc_, addr, size, ud):
        self._ret(0)

    def h_closedir(self, uc_, addr, size, ud):
        self._ret(0)

    # -- process / threads --------------------------------------------------
    def h___cxa_atexit(self, uc_, addr, size, ud):
        self.at_exit.append(uc_.reg_read(UC_ARM64_REG_X0))
        self._ret(0)

    h_atexit = h___cxa_atexit

    def h___stack_chk_fail(self, uc_, addr, size, ud):
        # canary trips are false positives under emulation (merged flattened
        # epilogues + chomper TLS). Instead of aborting, unwind ONE frame:
        # restore the caller's frame from [x29] and return to its LR.
        import unicorn.arm64_const as a
        import os
        x29 = uc_.reg_read(a.UC_ARM64_REG_X29)
        if os.environ.get("NC_IMPORT_LOG"):
            print(f"  [stack_chk_fail] x29={x29:#x} lr={uc_.reg_read(a.UC_ARM64_REG_LR):#x}")
        try:
            pair = bytes(uc_.mem_read(x29, 16))
            new_x29 = int.from_bytes(pair[0:8], "little")
            new_lr = int.from_bytes(pair[8:16], "little")
            if os.environ.get("NC_IMPORT_LOG"):
                print(f"    unwind -> x29={new_x29:#x} pc={new_lr:#x}")
            uc_.reg_write(a.UC_ARM64_REG_X29, new_x29)
            uc_.reg_write(a.UC_ARM64_REG_SP, x29 + 16)
            uc_.reg_write(a.UC_ARM64_REG_PC, new_lr)
        except Exception as e:  # noqa: BLE001
            if os.environ.get("NC_IMPORT_LOG"):
                print(f"    unwind failed: {e}")
            uc_.reg_write(a.UC_ARM64_REG_PC, uc_.reg_read(a.UC_ARM64_REG_LR))

    def h_abort(self, uc_, addr, size, ud):
        import unicorn.arm64_const as a
        pc = uc_.reg_read(a.UC_ARM64_REG_PC)
        lr = uc_.reg_read(a.UC_ARM64_REG_LR)
        raise RuntimeError(f"abort at pc={pc:#x} lr={lr:#x}")

    h_exit = h___cxa_atexit

    def h_sysconf(self, uc_, addr, size, ud):
        name = uc_.reg_read(UC_ARM64_REG_X0)
        # _SC_PAGESIZE=30(?), _SC_NPROCESSORS_ONLN=97 -> benign defaults
        self._ret(4096 if name in (30, 39, 40) else (8 if name == 97 else 0x100000))

    def h_getpagesize(self, uc_, addr, size, ud):
        self._ret(4096)

    def h_getauxval(self, uc_, addr, size, ud):
        self._ret(0)

    def h_getpid(self, uc_, addr, size, ud):
        self._ret(4242)

    h_gettid = h_getpid
    h_getppid = h_getpid
    h_getuid = h_getpid
    h_geteuid = h_getpid
    h_getgid = h_getpid
    h_getegid = h_getpid

    def h_getenv(self, uc_, addr, size, ud):
        self._ret(0)

    def h_pthread_create(self, uc_, addr, size, ud):
        import unicorn.arm64_const as a
        thread_fn = uc_.reg_read(a.UC_ARM64_REG_X2)
        arg = uc_.reg_read(a.UC_ARM64_REG_X3)
        self.created_threads.append((thread_fn, arg))
        self._ret(0)

    def h_pthread_join(self, uc_, addr, size, ud):
        self._ret(0)

    h_pthread_detach = h_pthread_join
    h_pthread_exit = h_pthread_join
    h_pthread_kill = h_pthread_join
    h_pthread_cancel = h_pthread_join
    h_pthread_setname_np = h_pthread_join
    h_pthread_mutex_init = h_pthread_join
    h_pthread_mutex_destroy = h_pthread_join
    h_pthread_mutex_lock = h_pthread_join
    h_pthread_mutex_trylock = h_pthread_join
    h_pthread_mutex_unlock = h_pthread_join
    h_pthread_mutexattr_init = h_pthread_join
    h_pthread_mutexattr_destroy = h_pthread_join
    h_pthread_mutexattr_settype = h_pthread_join
    h_pthread_cond_init = h_pthread_join
    h_pthread_cond_destroy = h_pthread_join
    h_pthread_cond_wait = h_pthread_join
    h_pthread_cond_timedwait = h_pthread_join
    h_pthread_cond_signal = h_pthread_join
    h_pthread_cond_broadcast = h_pthread_join
    h_pthread_once = h_pthread_join
    h_pthread_key_create = h_pthread_join
    h_pthread_key_delete = h_pthread_join
    h_pthread_setspecific = h_pthread_join
    h_pthread_getspecific = h_pthread_join
    h_pthread_attr_init = h_pthread_join
    h_pthread_attr_destroy = h_pthread_join
    h_pthread_attr_setdetachstate = h_pthread_join
    h_pthread_setschedparam = h_pthread_join
    h_pthread_getschedparam = h_pthread_join
    h_pthread_self = h_getpid
    h_prctl = h_pthread_join
    h_sched_yield = h_pthread_join
    h_nanosleep = h_pthread_join
    h_usleep = h_pthread_join
    h_sleep = h_pthread_join

    # -- dl / misc ----------------------------------------------------------
    def h_dlopen(self, uc_, addr, size, ud):
        self._ret(0)

    h_android_dlopen_ext = h_dlopen
    h_dlclose = h_free

    def h_dlsym(self, uc_, addr, size, ud):
        # resolve against loaded modules' .dynsym exports if we have a registry;
        # fall back to a fake callable stub so hook install succeeds
        name = self._cstr(uc_.reg_read(UC_ARM64_REG_X1)).decode("utf-8", "replace")
        for mod in getattr(self, "mods", []):
            if name in mod["exports"]:
                self._ret(mod["exports"][name])
                return
        buf = self.emu.create_buffer(8)
        uc_.mem_write(buf, (0xD2800000 | 0xC0).to_bytes(4, "little") + b"\x00\x00\x00\x00")

        def _fake(_uc, _a, _s, _u):
            self._ret(0)
        self.emu.add_hook(buf, _fake)
        self._ret(buf)

    def h_dladdr(self, uc_, addr, size, ud):
        # Dl_info {dli_fname, dli_fbase, dli_sname, dli_saddr}
        ptr = uc_.reg_read(UC_ARM64_REG_X0)
        info = uc_.reg_read(arm.UC_ARM64_REG_X1)
        for mod in getattr(self, "mods", []):
            if mod["base"] <= ptr < mod["end"]:
                uc_.mem_write(info, mod["name_ptr"].to_bytes(8, "little")
                              + mod["base"].to_bytes(8, "little")
                              + (0).to_bytes(8, "little") * 2)
                self._ret(1)
                return
        if info:
            uc_.mem_write(info, bytes(32))
        self._ret(0)

    def h_dl_iterate_phdr(self, uc_, addr, size, ud):
        # int dl_iterate_phdr(int (*cb)(dl_phdr_info*, size_t, void*), void* data)
        cb = uc_.reg_read(UC_ARM64_REG_X0)
        data = uc_.reg_read(arm.UC_ARM64_REG_X1)
        if not cb or not getattr(self, "mods", None):
            self._ret(0)
            return
        if not hasattr(self, "_cb_stop"):
            self._cb_stop = self.emu.create_buffer(8)
            uc_.mem_write(self._cb_stop, (0xD65F03C0).to_bytes(4, "little"))  # ret
        import unicorn.unicorn_const as uuc
        for mod in self.mods:
            info = self.emu.create_buffer(64)
            uc_.mem_write(info,
                          mod["base"].to_bytes(8, "little")
                          + mod["name_ptr"].to_bytes(8, "little")
                          + mod["phdr_ptr"].to_bytes(8, "little")
                          + int(mod["phnum"]).to_bytes(8, "little")
                          + bytes(32))
            ctx = uc_.context_save()
            uc_.reg_write(arm.UC_ARM64_REG_X0, info)
            uc_.reg_write(arm.UC_ARM64_REG_X1, 64)
            uc_.reg_write(arm.UC_ARM64_REG_X2, data)
            uc_.reg_write(arm.UC_ARM64_REG_LR, self._cb_stop)
            try:
                uc_.emu_start(cb, self._cb_stop)
                rc = uc_.reg_read(arm.UC_ARM64_REG_X0)
            except Exception:  # noqa: BLE001
                rc = 0
            uc_.context_restore(ctx)
            if rc:
                self._ret(rc)
                return
        self._ret(0)

    def h_dlerror(self, uc_, addr, size, ud):
        self._ret(0)

    def h_mmap(self, uc_, addr, size, ud):
        import unicorn.arm64_const as a
        n = (uc_.reg_read(a.UC_ARM64_REG_X1) + 0xFFF) & ~0xFFF
        self._ret(self._alloc(n))

    h_mmap64 = h_mmap

    def h_mprotect(self, uc_, addr, size, ud):
        self._ret(0)

    def h_munmap(self, uc_, addr, size, ud):
        self._ret(0)

    h_msync = h_munmap
    h_mlock = h_munmap
    h_munlock = h_munmap

    def h___system_property_get(self, uc_, addr, size, ud):
        uc_.mem_write(uc_.reg_read(UC_ARM64_REG_X1), b"\0")
        self._ret(0)

    h_inotify_init = h_getpid
    h_inotify_init1 = h_getpid

    def h_inotify_add_watch(self, uc_, addr, size, ud):
        self._ret(1)

    h_inotify_rm_watch = h_free

    def h_socket(self, uc_, addr, size, ud):
        self._ret(-1)

    h_connect = h_open
    h_bind = h_open
    h_listen = h_open
    h_accept = h_open
    h_send = h_open
    h_recv = h_open
    h_sendto = h_open
    h_recvfrom = h_open
    h_setsockopt = h_open
    h_getsockopt = h_open
    h_shutdown = h_open
    h_fork = h_getpid
    h_execve = h_open
    h_execl = h_open
    h_syscall = h_getpid
    h_uname = h_pthread_join
    h_clock_gettime = h_pthread_join
    h_gettimeofday = h_pthread_join
    h_time = h_getpid
    def h_gmtime(self, uc_, addr, size, ud):
        if not hasattr(self, "_tm_ptr"):
            self._tm_ptr = self.emu.create_buffer(64)
            uc_.mem_write(self._tm_ptr, bytes(64))
        self._ret(self._tm_ptr)

    h_localtime = h_gmtime
    h_mktime = h_getpid
    h_strftime = h_snprintf
    h_srand = h_free
    h_rand = h_getpid
    h_arc4random = h_getpid
    h_arc4random_uniform = h_getpid
    h_getrandom = h_open
    h_atoi = h_getpid
    h_atol = h_getpid
    h_strtoul = h_getpid
    h_strtol = h_getpid
    h_strtoll = h_getpid
    h_strtoull = h_getpid
    h_strtod = h_getpid
    h_strtof = h_getpid
    def h___errno(self, uc_, addr, size, ud):
        # must return a STABLE per-thread errno pointer; not malloc(x0)!
        if not hasattr(self, "_errno_ptr"):
            self._errno_ptr = self.emu.create_buffer(16)
            uc_.mem_write(self._errno_ptr, bytes(16))
        self._ret(self._errno_ptr)

    h___ctype_get_mb_cur_max = h_getpid
    h_toupper = h_getpid
    h_tolower = h_getpid
    h___assert2 = h_free
    h_android_get_application_target_sdk_version = h_getpid
    h___cxa_pure_virtual = h_free

    def h___cxa_guard_acquire(self, uc_, addr, size, ud):
        g = uc_.reg_read(UC_ARM64_REG_X0)
        state = uc_.mem_read(g, 1)[0]
        if state == 1:
            self._ret(0)
        elif state == 0:
            uc_.mem_write(g, b"\x02")
            self._ret(1)
        else:  # in progress (single-threaded emulation: reset)
            uc_.mem_write(g, b"\x00")
            self._ret(1)

    def h___cxa_guard_release(self, uc_, addr, size, ud):
        g = uc_.reg_read(UC_ARM64_REG_X0)
        uc_.mem_write(g, b"\x01")
        self._ret(0)

    def h___cxa_guard_abort(self, uc_, addr, size, ud):
        g = uc_.reg_read(UC_ARM64_REG_X0)
        uc_.mem_write(g, b"\x00")
        self._ret(0)

    h___cxa_throw = h_free
    h___cxa_begin_catch = h_free
    h___cxa_end_catch = h_free
    h___cxa_rethrow = h_free
    h___cxa_demangle = h_free
    h___gxx_personality_v0 = h_getpid


def read_cpp_string(emu, address):
    raw = emu.read_bytes(address, 24)
    if raw[23] & 0x80:  # libc++ long string: ptr@0, len@8
        pointer = int.from_bytes(raw[0:8], "little")
        length = int.from_bytes(raw[8:16], "little")
        return emu.read_bytes(pointer, length)
    return raw[: raw[23]]


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "init"

    rootfs = Path("/tmp/ncgp_rootfs")
    pid = 1337
    pdir = rootfs / f"proc/{pid}"
    pdir.mkdir(parents=True, exist_ok=True)
    maps = (
        "12c00000-12c01000 r--p 00000000 fd:00 1234 /data/app/com.ncsoft.aion2/lib/arm64/libncgp.so\n"
        "12c01000-13400000 r-xp 00001000 fd:00 1234 /data/app/com.ncsoft.aion2/lib/arm64/libncgp.so\n"
        "7f0000000000-7f0000100000 rw-p 00000000 00:00 0 [stack]\n"
    )
    (pdir / "maps").write_text(maps)
    (pdir / "cmdline").write_bytes(b"com.ncsoft.aion2\x00")
    (rootfs / "proc/self/maps").write_text(maps)
    (rootfs / "proc/self/cmdline").write_bytes(b"com.ncsoft.aion2\x00")
    trace = bool(os.environ.get("NC_TRACE"))
    if trace:
        logging.basicConfig(filename="/tmp/ncgp_trace.log", filemode="w",
                            level=logging.DEBUG, format="%(message)s")
    emu = Chomper(arch=ARCH_ARM64, mode=MODE_ARM, os_type=OS_ANDROID,
                  rootfs_path=str(rootfs),
                  trace_inst=trace)
    emu.android_os._pid = pid
    emu.android_os._tid = pid
    base_box = {}
    stubs = LibcStubs(emu)

    # patch missing-symbol resolution with our dispatcher
    orig_missing = emu.missing_symbol_required_callback

    def missing(uc_, addr, size, user_data):
        name = user_data["symbol_name"]
        print(f"  [import] {name} called")
        try:
            stubs.dispatch(name)(uc_, addr, size, user_data)
        except AttributeError:
            orig_missing(uc_, addr, size, user_data)

    emu.missing_symbol_required_callback = staticmethod(missing).__func__

    writes = []

    def watch_writes(uc_, access, address, size, value, _user):
        pc = uc_.reg_read(90)  # UC_ARM64_REG_PC
        writes.append((pc - base_box["base"], address - base_box["base"], size))

    module = emu.load_module(SO, exec_init_array=False, exec_objc_init=False)
    base = module.base
    base_box["base"] = base
    print(f"module loaded at base {base:#x}")

    # trace every sub_5998B4 string decryption during init
    pending = []
    dec_log = []

    def sdb_entry(uc_, addr, size, ud):
        import unicorn.arm64_const as a
        out = uc_.reg_read(a.UC_ARM64_REG_X0)
        vec = uc_.reg_read(a.UC_ARM64_REG_X1)
        begin = int.from_bytes(uc_.mem_read(vec, 8), "little")
        end = int.from_bytes(uc_.mem_read(vec + 8, 8), "little")
        pending.append((out, begin, end))

    def sdb_exit(uc_, addr, size, ud):
        if not pending:
            return
        out, begin, end = pending.pop()
        try:
            raw = bytes(uc_.mem_read(out, 24))
            if raw[23] & 0x80:
                pointer = int.from_bytes(raw[0:8], "little")
                length = int.from_bytes(raw[8:16], "little")
                pt = bytes(uc_.mem_read(pointer, min(length, 64))) if pointer else b"<null ptr>"
            else:
                pt = raw[: raw[23]]
            blob = bytes(uc_.mem_read(begin, end - begin)) if end > begin else b""
            off = begin - base if base <= begin < base + 0x5D1FC0 else begin
            dec_log.append((off, blob, pt))
        except Exception:  # noqa: BLE001
            pass

    emu.add_hook(base + SUB_5998B4, sdb_entry, return_callback=sdb_exit)

    emu.uc.hook_add(
        uc.UC_HOOK_MEM_WRITE,
        watch_writes,
        begin=base + REGION_LO,
        end=base + REGION_HI,
    )

    init_funcs = module.init_array
    print("init_array:", [hex(x - base) for x in init_funcs])

    pre = emu.read_bytes(base + REGION_LO, REGION_SZ)

    for fn in init_funcs:
        off = fn - base
        print(f"--- calling init {off:#x} ---")
        try:
            emu.call_address(fn)
        except Exception as e:  # noqa: BLE001
            print(f"init {off:#x} stopped: {type(e).__name__}: {e}")
            import unicorn.arm64_const as a
            pc = emu.uc.reg_read(a.UC_ARM64_REG_PC)
            print(f"    pc = {pc:#x}")
            continue

    post = emu.read_bytes(base + REGION_LO, REGION_SZ)

    print(f"\n=== {len(writes)} writes into string region ===")
    seen = set()
    for pc_off, addr_off, size in writes:
        key = (pc_off, addr_off & ~0xF)
        if key in seen:
            continue
        seen.add(key)
        print(f"  pc={pc_off:#x} wrote {size}B at region {addr_off + REGION_LO:#x}")
    bypage = {}
    for _, addr_off, size in writes:
        pg = (addr_off + REGION_LO) & ~0xFFF
        bypage[pg] = bypage.get(pg, 0) + size
    print("written pages:", {hex(k): v for k, v in sorted(bypage.items())})

    changed = [i for i in range(REGION_SZ) if pre[i] != post[i]]
    if changed:
        lo, hi = min(changed), max(changed)
        print(f"region bytes changed: {len(changed)} in [{REGION_LO+lo:#x}..{REGION_LO+hi:#x}]")
    else:
        print("region bytes UNCHANGED after init_array")

    (ART / "ncgp_region_pre_init.bin").write_bytes(pre)
    (ART / "ncgp_region_post_init.bin").write_bytes(post)

    print("\n=== globals after init ===")
    for goff, desc in GLOBALS.items():
        try:
            s = read_cpp_string(emu, base + goff)
            print(f"{desc}: {s!r}")
        except Exception as e:  # noqa: BLE001
            print(f"{desc}: <err {e}>")

    print(f"\n=== {len(dec_log)} sub_5998B4 decryptions during init ===")
    for off, blob, pt in dec_log[:300]:
        printable = sum(32 <= b < 127 or b == 0 for b in pt)
        tag = "OK " if printable >= max(1, len(pt) * 3 // 4) else "GAR"
        print(f"  [{tag}] off={off:#x} len={len(blob)} pt={pt[:48]!r}")

    if mode == "jnionload":
        # fake JavaVM**: pVM -> fake vtable of returning-0 stubs
        def _ret0(_uc, _a, _s, _u):
            stubs._ret(0)
        pvm = emu.create_buffer(8)
        vm = emu.create_buffer(0x400)
        emu.write_pointer(pvm, vm)
        for i in range(0x80):
            fp = emu.create_buffer(8)
            emu.add_hook(fp, _ret0)
            emu.write_pointer(vm + i * 8, fp)
        print("--- calling JNI_OnLoad ---")
        try:
            r = emu.call_address(base + 0x34824C, pvm)
            print(f"JNI_OnLoad returned {r:#x}")
        except Exception as e:  # noqa: BLE001
            print(f"JNI_OnLoad stopped: {type(e).__name__}: {e}")
            import unicorn.arm64_const as a
            pc = emu.uc.reg_read(a.UC_ARM64_REG_PC)
            print(f"    pc = {pc:#x}")
        post = emu.read_bytes(base + REGION_LO, REGION_SZ)
        changed = [i for i in range(REGION_SZ) if pre[i] != post[i]]
        print("region changed bytes:", len(changed),
              (hex(REGION_LO + min(changed)), hex(REGION_LO + max(changed))) if changed else "")
        (ART / "ncgp_region_post_jni.bin").write_bytes(post)
        print("\n=== globals after JNI_OnLoad ===")
        for goff, desc in GLOBALS.items():
            try:
                s = read_cpp_string(emu, base + goff)
                print(f"{desc}: {s!r}")
            except Exception as e:  # noqa: BLE001
                print(f"{desc}: <err {e}>")
        print(f"\n=== {len(dec_log)} sub_5998B4 decryptions total ===")
        for off, blob, pt in dec_log[:60]:
            printable = sum(32 <= b < 127 or b == 0 for b in pt)
            tag = "OK " if printable >= max(1, len(pt) * 3 // 4) else "GAR"
            print(f"  [{tag}] off={off:#x} len={len(blob)} pt={pt[:48]!r}")
        return

    if mode == "diff":
        return

    # cached KDF ctx over the runtime key image
    def runtime_ctx():
        keybuf = emu.create_buffer(64)
        emu.write_bytes(keybuf, emu.read_bytes(base + 0x15FF20, 16)
                         + emu.read_bytes(base + 0x1601D0, 16))
        ctx = emu.create_buffer(0x400)
        emu.call_address(base + SUB_KDF, keybuf, 32, ctx)
        return ctx

    ctx = runtime_ctx()
    ivbuf = emu.create_buffer(16)
    emu.write_bytes(ivbuf, emu.read_bytes(base + 0x160860, 16))

    def cbc_dec(off, n):
        inbuf = emu.create_buffer(n)
        outbuf = emu.create_buffer(n)
        emu.write_bytes(inbuf, emu.read_bytes(base + off, n))
        emu.call_address(base + SUB_CBC_DEC, outbuf, inbuf, n, ivbuf, ctx)
        return emu.read_bytes(outbuf, n)

    def decrypt_blob(off, n):
        blob = emu.read_bytes(base + off, n)
        vec = emu.create_buffer(16)
        data = emu.create_buffer(n)
        out = emu.create_buffer(24)
        emu.write_bytes(data, bytes(blob))
        emu.write_pointer(vec, data)
        emu.write_pointer(vec + 8, data + n)
        emu.call_address(base + SUB_5998B4, out, vec)
        return read_cpp_string(emu, out)

    print(f"\n=== runtime key  : {emu.read_bytes(base + 0x15FF20, 32).hex()}")
    print(f"=== runtime key2 : {emu.read_bytes(base + 0x1601D0, 32).hex()}")
    print(f"=== runtime IV   : {emu.read_bytes(base + 0x160860, 16).hex()}")

    print(f"\n=== {len(dec_log)} sub_5998B4 decryptions during init ===")
    import re as _re
    for off, blob, pt in dec_log[:300]:
        printable = sum(32 <= b < 127 or b == 0 for b in pt)
        tag = "OK " if printable >= max(1, len(pt) * 3 // 4) else "GAR"
        print(f"  [{tag}] off={off:#x} len={len(blob)} pt={pt[:48]!r}")

    if mode == "dec":
        off = int(sys.argv[2], 16)
        n = int(sys.argv[3]) if len(sys.argv) > 3 else 32
        n = (n + 15) & ~15
        print(f"blob {off:#x} ({n}B runtime image): {cbc_dec(off, n)!r}")
    elif mode == "scan":
        printable = re.compile(rb"^[\x20-\x7e]{5,}")
        hits = 0
        off = REGION_LO
        while off + 16 <= REGION_HI:
            try:
                pt = cbc_dec(off, 16)
            except Exception:  # noqa: BLE001
                off += 16
                continue
            m = printable.match(pt)
            if m:
                print(f"{off:#x}: {m.group(0)!r}")
                hits += 1
            off += 16
        print("hits:", hits)
    else:  # init
        for anchor, n in ((0x1936F8, 32), (0x15FBD0, 16), (0x15F880, 16),
                          (0x15F890, 16), (0x1609A0, 16), (0x160A60, 16),
                          (0x15FF30, 16), (0x191EBA, 16), (0x1937D8, 32),
                          (0x198029, 48)):
            try:
                print(f"  {anchor:#x}: {cbc_dec(anchor, n)!r}")
            except Exception as e:  # noqa: BLE001
                print(f"  {anchor:#x}: <err {e}>")


if __name__ == "__main__":
    main()
