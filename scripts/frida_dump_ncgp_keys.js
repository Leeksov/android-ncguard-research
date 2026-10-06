// NCPacker payload key dumper — AION 2 (com.ncsoft.aion2) static analysis support.
//
// Hooks the generic NCGP buffer cryptor sub_5C0D80 in libncgp.so and dumps, for every
// encrypted blob the game decrypts at startup:
//     { blob name, master key (state+4, 32B), folded key' (as computed), IV selector }
// With those values all shipped payloads decrypt offline:
//   assets/ncgp/{ncge,ncgn,ncgp,ncgw}.dat, libUnreal_.so, libncgm_.so
// (CFB, per-blob key = master XOR-folded with blob name — see docs/ncpacker-loader.md §5).
//
// Usage:
//   frida -U -f com.ncsoft.aion2 -l frida_dump_ncgp_keys.js --no-pause
// or attach after launch:
//   frida -U -n com.ncsoft.aion2 -l frida_dump_ncgp_keys.js
//
// Output: one JSON line per blob on the console; copy into unpacked/crypt_log.json.

'use strict';

const LIB = 'libncgp.so';
// sub_5C0D80: cryptor(state, name, data, len, dir)  — vaddr == file offset for this ELF
const CRYPTOR_OFF = 0x5C0D80;
// state layout (from static analysis): +0 iv-select dword, +4 master key(32B), +96 path,
// +120 mem base, +56 index map
const ST_IVSEL = 0x0;
const ST_MASTER = 0x4;

function hex(ptr, n) {
    const out = [];
    for (let i = 0; i < n; i++) out.push(ptr.add(i).readU8().toString(16).padStart(2, '0'));
    return out.join('');
}

function readName(p) {
    try { return p.readUtf8String(); } catch (e) { return '<unreadable:' + p + '>'; }
}

function dumpBlob(state, namePtr, dataPtr, len, dir) {
    let rec;
    try {
        rec = {
            name: readName(namePtr),
            dir: dir,
            len: len,
            ivsel: state.add(ST_IVSEL).readU32(),
            master_key: hex(state.add(ST_MASTER), 32),
            data_head: hex(dataPtr, Math.min(16, len)),
        };
    } catch (e) {
        rec = { error: String(e), state: String(state), name: String(namePtr) };
    }
    console.log('[NCGP-KEY] ' + JSON.stringify(rec));
}

function install(base) {
    const addr = base.add(CRYPTOR_OFF);
    console.log('[NCGP-KEY] hooking cryptor @ ' + addr);
    Interceptor.attach(addr, {
        onEnter(args) {
            // args: state(X0), name(X1), data(X2), len(X3), dir(X4)
            dumpBlob(args[0], args[1], args[2], args[3].toInt32(), args[4].toInt32());
        },
    });

    // Secondary choke point: string decryptor sub_599968 — dumps every decrypted string
    // (thread names, dlsym targets, RegisterNatives names). Verbose; comment out if noisy.
    const SDEC_OFF = 0x599968;
    Interceptor.attach(base.add(SDEC_OFF), {
        onEnter(args) { this.in = args[0]; this.len = args[1].toInt32(); },
        onLeave() {
            try {
                const s = this.in.readUtf8String(this.len);
                if (s && s.length) console.log('[NCGP-STR] ' + JSON.stringify(s));
            } catch (e) { /* non-utf8 blob, skip */ }
        },
    });
}

function findBase() {
    const m = Process.findModuleByName(LIB);
    return m ? m.base : null;
}

function main() {
    const base = findBase();
    if (base) { install(base); return; }
    // library not loaded yet (we spawned): wait for it
    const resolver = setInterval(() => {
        const b = findBase();
        if (b) { clearInterval(resolver); install(b); }
    }, 50);
}
main();
