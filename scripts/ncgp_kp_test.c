// Native ground-truth harness for libncgp.so custom-crypto island.
// Maps PT_LOAD segments at vaddr+DELTA and calls the KDF + CBC decrypt
// natively (Apple Silicon). Used to validate Unicorn emulation and to
// decrypt NCPacker's obfuscated strings.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <errno.h>

typedef uint64_t Elf64_Addr;
typedef uint64_t Elf64_Off;
typedef uint16_t Elf64_Half;
typedef uint32_t Elf64_Word;
typedef int32_t Elf64_Sword;
typedef uint64_t Elf64_Xword;
typedef int64_t Elf64_Sxword;
#define PT_LOAD 1
typedef struct {
    unsigned char e_ident[16];
    Elf64_Half e_type; Elf64_Half e_machine; Elf64_Word e_version;
    Elf64_Addr e_entry; Elf64_Off e_phoff; Elf64_Off e_shoff;
    Elf64_Word e_flags; Elf64_Half e_ehsize; Elf64_Half e_phentsize;
    Elf64_Half e_phnum; Elf64_Half e_shentsize; Elf64_Half e_shnum;
    Elf64_Half e_shstrndx;
} Elf64_Ehdr;
typedef struct {
    Elf64_Word p_type; Elf64_Word p_flags; Elf64_Off p_offset;
    Elf64_Addr p_vaddr; Elf64_Addr p_paddr; Elf64_Xword p_filesz;
    Elf64_Xword p_memsz; Elf64_Xword p_align;
} Elf64_Phdr;

#ifndef DELTA
#define DELTA 0x1000000000ULL
#endif

static uint64_t off_of(int fd, uint64_t off, void **buf, size_t sz) {
    (void)fd;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <libncgp.so> [hexoff len ...]\n", argv[0]); return 1; }
    int fd = open(argv[1], O_RDONLY);
    struct stat st; fstat(fd, &st);
    uint8_t *f = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    Elf64_Ehdr *eh = (Elf64_Ehdr *)f;
    Elf64_Phdr *ph = (Elf64_Phdr *)(f + eh->e_phoff);
    // Reserve one contiguous aligned RW region covering all PT_LOADs,
    // copy each segment at vaddr, then flip the whole region to RX.
    uint64_t lo = ~0ULL, hi = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD) continue;
        if (ph[i].p_vaddr < lo) lo = ph[i].p_vaddr;
        uint64_t e = ph[i].p_vaddr + ph[i].p_memsz;
        if (e > hi) hi = e;
    }
    uint64_t base = (DELTA + lo) & ~0xFFFULL;
    size_t total = ((DELTA + hi + 0xFFF) & ~0xFFFULL) - base;
    uint8_t *img = mmap((void *)base, total, PROT_READ | PROT_WRITE,
                        MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0);
    if (img != (void *)base) { fprintf(stderr, "reserve fail: %s\n", strerror(errno)); return 1; }
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD) continue;
        memcpy(img + (ph[i].p_vaddr + DELTA - base), f + ph[i].p_offset, ph[i].p_filesz);
    }
    if (mprotect(img, total, PROT_READ | PROT_EXEC) != 0) { perror("mprotect"); return 1; }
    // TLS canary page
    void *tls = mmap(NULL, 0x10000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    __asm__ volatile("msr TPIDR_EL0, %0" :: "r"(tls));

    void *heap = mmap(NULL, 0x100000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    uint8_t *key = heap;
    uint8_t *ctx = (uint8_t *)heap + 0x1000;
    uint8_t *iv  = (uint8_t *)heap + 0x2000;
    uint8_t *in  = (uint8_t *)heap + 0x3000;
    uint8_t *out = (uint8_t *)heap + 0x4000;

    // key blob + iv straight from file offsets (== vaddrs in first segments)
    memcpy(key, f + 0x15FF20, 32);
    memcpy(key + 32, f + 0x1601D0, 32);
    memcpy(iv, f + 0x160860, 16);

    void (*kdf)(void *, unsigned, void *) = (void (*)(void *, unsigned, void *))(0x596328ULL + DELTA);
    void (*cbc)(void *, void *, unsigned, void *, void *) =
        (void (*)(void *, void *, unsigned, void *, void *))(0x5978D4ULL + DELTA);
    void (*blk)(void *, void *, void *) = (void (*)(void *, void *, void *))(0x596D58ULL + DELTA);
    void (*enc)(void *, void *, void *) = (void (*)(void *, void *, void *))(0x5964B0ULL + DELTA);

    kdf(key, 32, ctx);
    memcpy(ctx + 0x304, iv, 16);   // IV lives inside ctx, like sub_599968 does
    fprintf(stderr, "ctx+0x300 = 0x%x\n", *(unsigned *)(ctx + 0x300));

    if (argc >= 4) {
        for (int i = 2; i + 1 < argc; i += 2) {
            unsigned long off = strtoul(argv[i], NULL, 16);
            unsigned len = (unsigned)strtoul(argv[i + 1], NULL, 0);
            fprintf(stderr, "cbc on 0x%lx\n", off);
            memcpy(in, f + off, len);
            cbc(out, in, len, iv, ctx);
            printf("0x%lx: ", off);
            fwrite(out, 1, len, stdout);
            printf("\n");
        }
        return 0;
    }

    fprintf(stderr, "kdf done\n");
    // known plaintext test
    const char *guesses[] = {"loadClass", "forName", "getResource", "getResourceAsStream", "getClassLoader", "java/lang/Class", "java/lang/Object", "defineClass", "findLibrary", "getDeclaredMethod"};
    uint8_t guessbuf[64];
    for (int gi = 0; gi < 10; gi++) {
        memset(guessbuf, 0, 64);
        strcpy((char*)guessbuf, guesses[gi]);
        unsigned L = (strlen(guesses[gi]) + 16) & ~15ULL;
        cbc(out, guessbuf, L, iv, ctx);
        printf("enc %-24s -> ", guesses[gi]);
        for (unsigned j = 0; j < L; j++) printf("%02x", out[j]);
        printf("\n");
    }
    printf("target blob 191eba       -> ");
    for (int j = 0; j < 32; j++) printf("%02x", f[0x191eba + j]);
    printf("\n");

    // self-test: block roundtrip
    uint8_t pt[16] = "0123456789ABCDEF";
    uint8_t ct[16], rt[16];
    fprintf(stderr, "calling enc\n");
    enc(ct, pt, ctx);
    fprintf(stderr, "enc done\n");
    fprintf(stderr, "calling dec\n");
    blk(rt, ct, ctx);
    fprintf(stderr, "dec done\n");
    printf("roundtrip: %s\n", memcmp(pt, rt, 16) == 0 ? "OK" : "FAIL");

    // decrypt the two known blobs
    unsigned long offs[2] = {0x160A60, 0x15FF30};
    for (int k = 0; k < 2; k++) {
        unsigned long off = offs[k];
        memcpy(in, f + off, 16);
        cbc(out, in, 16, iv, ctx);
        printf("0x%lx: ", off);
        fwrite(out, 1, 16, stdout);
        printf("\n");
    }
    return 0;
}
