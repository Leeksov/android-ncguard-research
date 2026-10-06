// NCPacker payload master-key KPA sweep (native, Apple Silicon).
//
// For each 32-byte candidate K (from various sources), test the documented
// payload recipe against every packed file:
//   key' = K[i] ^ name[i % strlen(name)]      (name = blob name, "" = no fold)
//   ctx  = sub_596328(key', klen)             (klen in {16,24,32})
//   IV   = K[sel : sel+16] (sel 0..16) | IV@0x160860 | zero
//   pt   = sub_597D4C(cipher, len, iv, ctx)   (CFB decrypt)
// plus a CBC first-block cross-check (sub_5978D4 block 0). Magic check on
// the first bytes.
//
// Modes:
//   dat16    <file>  : candidates = string-cipher (CBC, SKEY||IV) decrypt of
//                      each 16-aligned 32B window of <file>
//   slide    <file>  : same, 1-byte slide
//   raw16    <file> [lo hi] : raw 32B windows (16-aligned) of file[lo:hi]
//   rawslide <file> [lo hi] : raw 1-byte slide
// usage: ncgp_kp_sweep <libncgp.so> <mode> <file> [lo hi]
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>
#include <ucontext.h>
static unsigned long long g_canary_pc[64];
static int g_ncanary;
static int is_canary_pc(unsigned long long pc) {
    for (int i = 0; i < g_ncanary; i++) if (g_canary_pc[i] == pc) return 1;
    return 0;
}
static void *g_tls;
static void segv(int sig, siginfo_t *si, void *uc0) {
    ucontext_t *uc = (ucontext_t *)uc0;
    unsigned long long pc = (unsigned long long)uc->uc_mcontext->__ss.__pc;
    // macOS silently resets TPIDR_EL0 behind user writes / mmaps (observed
    // values ~0x1000-0x2000), breaking every [tpidr+0x28] canary read.
    // Low memory cannot be MAP_FIXED'd, so emulate the canary load instead:
    // if the faulting instruction is a 64-bit LDR from a small address,
    // deliver canary value 0 and skip it (consistent: both the prologue store
    // and the epilogue load see 0).
    unsigned long long fa = (unsigned long long)si->si_addr;
    // emulate ONLY whitelisted canary loads; anything else aborts loudly
    // (silent zeroing corrupts the cipher and yields phantom magic hits).
    if (is_canary_pc(pc)) {
        unsigned int w = *(volatile unsigned int *)pc;
        uc->uc_mcontext->__ss.__x[w & 31u] = 0;
        uc->uc_mcontext->__ss.__pc = pc + 4;
        return;
    }
    fprintf(stderr, "SEGV(non-canary) pc=%llx fa=%llx\n", pc, fa);
    _exit(139);
}

typedef uint64_t u64; typedef uint32_t u32; typedef uint16_t u16; typedef uint8_t u8;
typedef struct { u8 e_ident[16]; u16 e_type, e_machine; u32 e_version;
 u64 e_entry, e_phoff, e_shoff; u32 e_flags; u16 e_ehsize, e_phentsize,
 e_phnum, e_shentsize, e_shnum, e_shstrndx; } Ehdr;
typedef struct { u32 p_type, p_flags; u64 p_offset, p_vaddr, p_paddr, p_filesz,
 p_memsz, p_align; } Phdr;
#define PT_LOAD 1
#ifndef DELTA
#define DELTA 0x400000000ULL
#endif

typedef void (*kdf_fn)(void *, unsigned, void *);
typedef void (*cfb_fn)(void *, void *, unsigned, void *, void *);
typedef void (*cbc_fn)(void *, void *, unsigned, void *, void *);

static u8 *g_img;           // mapped image (vaddr+DELTA)
static kdf_fn KDF; static cfb_fn CFB; static cbc_fn CBC;
static u8 SKEY[32], IVSTR[16];
static u64 ncandidates;

static const char *NAMES[] = {
    "ncge.dat","ncgn.dat","ncgp.dat","ncgw.dat",
    "ncge","ncgn","ncgp","ncgw",
    "libUnreal_.so","libUnreal.so","libUnreal","Unreal",
    "libncgm_.so","libncgm.so","libncgm","ncgm",
    "libnccr.so","libnccr","libncgpa.so","libncgpa",
    "libpsoservice.so","libpsoservice",
    "classes.dex","",
};
#define NNAMES (sizeof(NAMES)/sizeof(NAMES[0]))

typedef struct { const char *path; u8 *data; size_t size; const char *tag; } Target;
static Target TARGETS[16]; static int ntargets;

static int magic_ok(const u8 *p) {
    if (!memcmp(p, "dex\n", 4) &&
        (!memcmp(p+4, "035", 3) || !memcmp(p+4, "037", 3) || !memcmp(p+4, "039", 3)))
        return 1;
    if (!memcmp(p, "\x7f""ELF", 4) && p[4] == 2) return 1;
    if (!memcmp(p, "PK\x03\x04", 4)) return 1;
    if (!memcmp(p, "ncgp", 4) || !memcmp(p, "NCGP", 4)) return 1;
    if (p[0] == '{' && (p[1] == '"' || p[1] == '\n' || p[1] == ' ')) {
        int pr = 0;
        for (int i = 2; i < 32; i++) if (p[i] >= 32 && p[i] < 127) pr++;
        if (pr >= 26) return 1;
    }
    return 0;
}

static void test_candidate(const u8 *K, const char *src, u64 off) {
    ncandidates++;
    __asm__ volatile("msr TPIDR_EL0, %0" :: "r"(g_tls));
    if (ncandidates % 100 == 0) fprintf(stderr, "cand %llu off=%llx\n", (unsigned long long)ncandidates, (unsigned long long)off);
    u8 keyp[32] __attribute__((aligned(16))), ctx[0x400] __attribute__((aligned(16))), iv[16] __attribute__((aligned(16))), pt[64] __attribute__((aligned(16)));
    static const int KLENS[3] = {16, 24, 32};
    for (int ni = 0; ni < (int)NNAMES; ni++) {
        const char *nm = NAMES[ni];
        size_t nl = strlen(nm);
        for (int kl = 0; kl < 3; kl++) {
            int klen = KLENS[kl];
            for (int i = 0; i < klen; i++)
                keyp[i] = K[i] ^ (nl ? (u8)nm[i % nl] : 0);
            KDF(keyp, (unsigned)klen, ctx);
            // IV candidates
            u8 ivs[19][16] __attribute__((aligned(16))); int niv = 0;
            for (int sel = 0; sel <= 16; sel++) { memcpy(ivs[niv], K + sel, 16); niv++; }
            memcpy(ivs[niv], IVSTR, 16); niv++;
            memcpy(ivs[niv], "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16); niv++;
            for (int v = 0; v < niv; v++) {
                memcpy(iv, ivs[v], 16);
                for (int t = 0; t < ntargets; t++) {
                    // cheap first: CFB first block (P0 = C0 ^ E(IV))
                    memset(pt, 0, 16);
                    CFB(pt, TARGETS[t].data, 16, iv, ctx);
                    if (!magic_ok(pt)) goto try_cbc;
                    {
                        size_t n = TARGETS[t].size < 48 ? TARGETS[t].size : 48;
                        memset(pt, 0, sizeof pt);
                        CFB(pt, TARGETS[t].data, (unsigned)n, iv, ctx);
                        printf("HIT CFB src=%s+0x%llx name=%s klen=%d sel=%d file=%s pt=%02x%02x%02x%02x %.40s\n",
                               src, (unsigned long long)off, nm, klen, v,
                               TARGETS[t].tag, pt[0], pt[1], pt[2], pt[3], pt+4);
                    }
                    try_cbc:
                    memset(pt, 0, 16);
                    CBC(pt, TARGETS[t].data, 16, iv, ctx);
                    if (magic_ok(pt))
                        printf("HIT CBC src=%s+0x%llx name=%s klen=%d sel=%d file=%s pt=%02x%02x%02x%02x %.40s\n",
                               src, (unsigned long long)off, nm, klen, v,
                               TARGETS[t].tag, pt[0], pt[1], pt[2], pt[3], pt+4);
                }
            }
        }
    }
}

int main(int argc, char **argv) {
    { struct sigaction sa; memset(&sa, 0, sizeof sa);
      sa.sa_sigaction = segv; sa.sa_flags = SA_SIGINFO;
      sigaction(SIGSEGV, &sa, 0); sigaction(SIGBUS, &sa, 0); }
    if (argc < 4) {
        fprintf(stderr, "usage: %s libncgp.so <dat16|slide|raw16|rawslide> file [lo hi]\n", argv[0]);
        return 1;
    }
    // map libncgp
    int fd = open(argv[1], O_RDONLY); struct stat st; fstat(fd, &st);
    u8 *f = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    Ehdr *eh = (Ehdr *)f; Phdr *ph = (Phdr *)(f + eh->e_phoff);
    u64 lo = ~0ULL, hi = 0;
    for (int i = 0; i < eh->e_phnum; i++) if (ph[i].p_type == PT_LOAD) {
        if (ph[i].p_vaddr < lo) lo = ph[i].p_vaddr;
        u64 e = ph[i].p_vaddr + ph[i].p_memsz; if (e > hi) hi = e;
    }
    u64 base = (DELTA + lo) & ~0xFFFULL;
    size_t total = ((DELTA + hi + 0xFFF) & ~0xFFFULL) - base;
    g_img = mmap((void *)base, total, PROT_READ|PROT_WRITE, MAP_FIXED|MAP_ANON|MAP_PRIVATE, -1, 0);
    if (g_img != (void *)base) { fprintf(stderr, "reserve fail\n"); return 1; }
    for (int i = 0; i < eh->e_phnum; i++) if (ph[i].p_type == PT_LOAD)
        memcpy(g_img + (ph[i].p_vaddr + DELTA - base), f + ph[i].p_offset, ph[i].p_filesz);
    // targeted canary neutralization: inside the six hot crypto functions the
    // [tpidr+0x28] slot is ONLY the stack canary (self-consistent at 0);
    // patch "mrs xt,tpidr ; ldr xn,[xt,#0x28]" pairs there to "orr xn,xzr,xzr".
    // (A global patch breaks emutls, which stores its control in the same slot
    // elsewhere; macOS also resets TPIDR under user code, hence this whole mess.)
    if (!getenv("NO_CANARY_PATCH")) {
        static const u64 FN[6][2] = {
            {0x596328, 0x5964B0},  // sub_596328 KDF
            {0x593E2C, 0x5945AC},  // sub_593E2C schedule
            {0x5964B0, 0x596D58},  // sub_5964B0 block enc
            {0x596D58, 0x597774},  // sub_596D58 block dec
            {0x5978D4, 0x597B74},  // sub_5978D4 CBC dec
            {0x597D4C, 0x59808C},  // sub_597D4C CFB dec
        };
        u8 *p = g_img + (DELTA - base);
        int np = 0;
        for (int f = 0; f < 6; f++) {
            int tls_reg = -1;   // which register currently holds tpidr
            for (u64 i = FN[f][0]; i + 4 <= FN[f][1]; i += 4) {
                u32 w; memcpy(&w, p + i, 4);
                if ((w & 0xFFFFFFE0u) == 0xD53BD040u) {   // mrs xt, tpidr_el0
                    tls_reg = (int)(w & 31u);
                    continue;
                }
                if (tls_reg >= 0 &&
                    (w & 0xFFC00000u) == 0xF9400000u &&       // ldr xn,[xm,#imm]
                    ((w >> 10) & 0xFFFu) == 5 &&              // imm 0x28
                    ((w >> 5) & 31u) == (u32)tls_reg) {
                    *(u32 *)(p + i) = 0xAA1F03E0u | (w & 31u); // orr xn,xzr,xzr
                    np++;
                    continue;
                }
                // tls_reg invalidated if anything writes it (rd == tls_reg)
                if (tls_reg >= 0 && (w & 31u) == (u32)tls_reg)
                    tls_reg = -1;
            }
        }
        fprintf(stderr, "hot-func canary patches: %d\n", np);
        for (int f = 0; f < 6; f++) {
            int tls_reg = -1;
            for (u64 i = FN[f][0]; i + 4 <= FN[f][1]; i += 4) {
                u32 w; memcpy(&w, p + i, 4);
                if ((w & 0xFFFFFFE0u) == 0xD53BD040u) { tls_reg = (int)(w & 31u); continue; }
                if (tls_reg >= 0 &&
                    (w & 0xFFC00000u) == 0xF9400000u &&
                    ((w >> 10) & 0xFFFu) == 5 &&
                    ((w >> 5) & 31u) == (u32)tls_reg) {
                    if (g_ncanary < 64) g_canary_pc[g_ncanary++] = base + i;
                    continue;
                }
                if (tls_reg >= 0 && (w & 31u) == (u32)tls_reg) tls_reg = -1;
            }
        }
        fprintf(stderr, "canary whitelist sites: %d\n", g_ncanary);
    }
    if (mprotect(g_img, total, PROT_READ|PROT_EXEC)) { perror("mprotect"); return 1; }

    memcpy(SKEY, f + 0x15FF20, 16); memcpy(SKEY + 16, f + 0x1601D0, 16);
    memcpy(IVSTR, f + 0x160860, 16);
    void *tls = mmap(NULL, 0x10000, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0);
    g_tls = tls;
#define CHK(tag) do { void *_b; __asm__ volatile("mrs %0, TPIDR_EL0" : "=r"(_b));     fprintf(stderr, "[tpidr] " tag " = %p\n", _b); } while (0)
    if (argc > 2 && !strcmp(argv[2], "one")) {
        setbuf(stdout, NULL);
        u64 off = strtoull(argv[4], 0, 0);
        u8 sctx[0x400] __attribute__((aligned(16))), keybuf[32] __attribute__((aligned(16)));
        u8 inb[64] __attribute__((aligned(16))), outb[64] __attribute__((aligned(16)));
        u8 K[32] __attribute__((aligned(16))), ivz[16] = {0}, iv[16] __attribute__((aligned(16)));
        memcpy(iv, IVSTR, 16);
        int nfd = open(argv[3], O_RDONLY); struct stat nst; fstat(nfd, &nst);
        u8 *tgt = mmap(NULL, nst.st_size, PROT_READ, MAP_PRIVATE, nfd, 0);
        KDF(SKEY, 32, sctx);
        memcpy(inb, f + off, 32);
        CBC(K, inb, 32, iv, sctx);
        printf("K      : "); for (int i=0;i<32;i++) printf("%02x", K[i]); printf("\n");
        for (int i=0;i<32;i++) keybuf[i] = K[i] ^ (u8)"ncgp"[i%4];
        printf("folded : "); for (int i=0;i<32;i++) printf("%02x", keybuf[i]); printf("\n");
        KDF(keybuf, 32, sctx);
        memcpy(inb, tgt, 64);
        CBC(outb, inb, 64, ivz, sctx);
        printf("CBC P0 : "); for (int i=0;i<16;i++) printf("%02x", outb[i]); printf("\n");
        return 0;
    }
    if (argc > 2 && !strcmp(argv[2], "selftest")) {
        setbuf(stdout, NULL);
        u8 sctx[0x400] __attribute__((aligned(16)));
        u8 inb[32] __attribute__((aligned(16))), outb[32] __attribute__((aligned(16)));
        u8 enc[32] __attribute__((aligned(16)));
        u8 iv[16] __attribute__((aligned(16)));
        memcpy(iv, IVSTR, 16);
        void (*ENC)(void*,void*,unsigned,void*,void*) = (void(*)(void*,void*,unsigned,void*,void*))(0x597774ULL + DELTA);
        KDF(SKEY, 32, sctx);
        memcpy(inb, f + 0x1936F8, 32);
        CBC(outb, inb, 32, iv, sctx);
        printf("selftest blob 0x1936F8: %.32s\n", outb);
        ENC(enc, outb, 32, iv, sctx);
        printf("re-enc matches cipher: %d\n", !memcmp(enc, inb, 32));
        return 0;
    }
    KDF = (kdf_fn)(0x596328ULL + DELTA);
    CFB = (cfb_fn)(0x597D4CULL + DELTA);
    CBC = (cbc_fn)(0x5978D4ULL + DELTA);

    // targets: payload files (paths hardcoded relative to research dir)
    const char *tdir = argc > 6 ? argv[6] : "..";
    const char *tags[] = {"ncge","ncgn","ncgp","ncgw","libncgm_","libUnreal_","libnccr","libncgpa","libpsoservice","libUnreal"};
    const char *rels[] = {"apk/base_apk/assets/ncgp/ncge.dat","apk/base_apk/assets/ncgp/ncgn.dat",
        "apk/base_apk/assets/ncgp/ncgp.dat","apk/base_apk/assets/ncgp/ncgw.dat",
        "apk/libs/libncgm_.so","apk/libs/libUnreal_.so","apk/libs/libnccr.so",
        "apk/libs/libncgpa.so","apk/libs/libpsoservice.so","apk/libs/libUnreal.so"};
    int order[10] = {0, 1, 4, 5, 2, 3, 6, 7, 8, 9};  // core: ncge,ncgn,libncgm_,libUnreal_
    int nrels = (argc > 7 && !strcmp(argv[7], "all")) ? 10 : 4;
    for (int ii = 0; ii < nrels; ii++) {
        int i = order[ii];
        char p[512]; snprintf(p, sizeof p, "%s/%s", tdir, rels[i]);
        int tfd = open(p, O_RDONLY);
        if (tfd < 0) continue;
        struct stat tst; fstat(tfd, &tst);
        TARGETS[ntargets].data = mmap(NULL, tst.st_size, PROT_READ, MAP_PRIVATE, tfd, 0);
        TARGETS[ntargets].size = tst.st_size;
        TARGETS[ntargets].tag = tags[i];
        ntargets++;
        close(tfd);
    }
    CHK("targets done");
    fprintf(stderr, "targets=%d\n", ntargets);

    // candidate source
    int sfd = open(argv[3], O_RDONLY); struct stat sst; fstat(sfd, &sst);
    u8 *sdata = mmap(NULL, sst.st_size, PROT_READ, MAP_PRIVATE, sfd, 0);
    u64 rlo = argc > 4 ? strtoull(argv[4], 0, 0) : 0;
    u64 rhi = argc > 5 ? strtoull(argv[5], 0, 0) : (u64)sst.st_size;
    if (rhi > (u64)sst.st_size) rhi = sst.st_size;

    __asm__ volatile("msr TPIDR_EL0, %0" :: "r"(tls));   // AFTER all mmaps (macOS mmap resets TPIDR)
    u8 cand[32] __attribute__((aligned(16))), ct[32] __attribute__((aligned(16))), dec[32] __attribute__((aligned(16)));
    const char *mode = argv[2];
    if (!strcmp(mode, "dat16") || !strcmp(mode, "slide")) {
        int step = !strcmp(mode, "dat16") ? 16 : 1;
        u8 sctx[0x400] __attribute__((aligned(16)));
        KDF(SKEY, 32, sctx);
        for (u64 o = rlo; o + 32 <= rhi; o += step) {
            memcpy(ct, sdata + o, 32);
            CBC(dec, ct, 32, IVSTR, sctx);
            test_candidate(dec, argv[3], o);
        }
    } else {
        int step = !strcmp(mode, "raw16") ? 16 : 1;
        for (u64 o = rlo; o + 32 <= rhi; o += step) {
            memcpy(cand, sdata + o, 32);
            test_candidate(cand, argv[3], o);
        }
    }
    fprintf(stderr, "done, candidates=%llu\n", (unsigned long long)ncandidates);
    return 0;
}
