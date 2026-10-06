// Brute-force the NCGP string-cipher key/IV by scanning all rodata 16-byte
// aligned windows as candidate keys (len 16 and 32 via the binary's own KDF),
// XOR-ing candidate IVs, and scoring printable-ASCII output on known blobs.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <errno.h>

typedef uint64_t Elf64_Addr; typedef uint64_t Elf64_Off; typedef uint16_t Elf64_Half;
typedef uint32_t Elf64_Word; typedef uint64_t Elf64_Xword;
#define PT_LOAD 1
typedef struct { unsigned char e_ident[16]; Elf64_Half e_type, e_machine; Elf64_Word e_version;
 Elf64_Addr e_entry; Elf64_Off e_phoff, e_shoff; Elf64_Word e_flags; Elf64_Half e_ehsize,
 e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx; } Elf64_Ehdr;
typedef struct { Elf64_Word p_type, p_flags; Elf64_Off p_offset; Elf64_Addr p_vaddr, p_paddr;
 Elf64_Xword p_filesz, p_memsz, p_align; } Elf64_Phdr;
#ifndef DELTA
#define DELTA 0x400000000ULL
#endif

static int printable(const uint8_t *p, int n) {
    int c = 0;
    for (int i = 0; i < n; i++) if (p[i] == 0 || (p[i] >= 32 && p[i] < 127)) c++;
    return c;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s libncgp.so\n", argv[0]); return 1; }
    int fd = open(argv[1], O_RDONLY); struct stat st; fstat(fd, &st);
    uint8_t *f = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    Elf64_Ehdr *eh = (Elf64_Ehdr *)f; Elf64_Phdr *ph = (Elf64_Phdr *)(f + eh->e_phoff);
    uint64_t lo = ~0ULL, hi = 0;
    for (int i = 0; i < eh->e_phnum; i++) if (ph[i].p_type == PT_LOAD) {
        if (ph[i].p_vaddr < lo) lo = ph[i].p_vaddr;
        if (ph[i].p_vaddr + ph[i].p_memsz > hi) hi = ph[i].p_vaddr + ph[i].p_memsz;
    }
    uint64_t base = (DELTA + lo) & ~0xFFFULL;
    size_t total = ((DELTA + hi + 0xFFF) & ~0xFFFULL) - base;
    uint8_t *img = mmap((void *)base, total, PROT_READ|PROT_WRITE, MAP_FIXED|MAP_ANON|MAP_PRIVATE, -1, 0);
    if (img != (void *)base) { fprintf(stderr, "reserve fail: %s\n", strerror(errno)); return 1; }
    for (int i = 0; i < eh->e_phnum; i++) if (ph[i].p_type == PT_LOAD)
        memcpy(img + (ph[i].p_vaddr + DELTA - base), f + ph[i].p_offset, ph[i].p_filesz);
    if (mprotect(img, total, PROT_READ|PROT_EXEC)) { perror("mprotect"); return 1; }
    void *tls = mmap(NULL, 0x10000, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0);
    __asm__ volatile("msr TPIDR_EL0, %0" :: "r"(tls));
    uint64_t chk; __asm__ volatile("mrs %0, TPIDR_EL0" : "=r"(chk));
    fprintf(stderr, "tpidr set: %p -> 0x%llx (mapped check follows)\n", tls, (unsigned long long)chk);
    void *heap = mmap(NULL, 0x400000, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0);
    uint8_t *key = heap, *ctx = heap+0x1000, *tmp = heap+0x2000, *dt = heap+0x3000;

    void (*kdf)(void*, unsigned, void*) = (void(*)(void*,unsigned,void*))(0x596328ULL+DELTA);
    void (*Dc)(void*, void*, void*) = (void(*)(void*,void*,void*))(0x596D58ULL+DELTA);

    // target blobs (single-block thread names)
    unsigned long blobs[4] = {0x15FBD0, 0x15F880, 0x15F890, 0x1609A0};
    uint8_t cts[4][16]; uint8_t ivs[6][16];
    for (int i = 0; i < 4; i++) memcpy(cts[i], f + blobs[i], 16);
    // IV candidates
    memset(ivs[0], 0, 16);                                    // zero
    memcpy(ivs[1], f + 0x160860, 16);                         // embedded IV
    memcpy(ivs[2], f + 0x15FF40, 16);                         // pad blob
    memcpy(ivs[3], f + 0x1601D0, 16);                         // key2 prefix
    memcpy(ivs[4], f + 0x15FF20, 16);                         // key prefix
    memcpy(ivs[5], f + 0x1601D0 + 16, 16);                    // key2 second half

    unsigned long start = 0x15F000, end = 0x1E6C06 - 32;
    int hits = 0;
    for (unsigned long off = start; off < end; off += 16) {
        if ((off & 0xFFFF) == 0) fprintf(stderr, "progress 0x%lx\n", off);
        for (int kl = 0; kl < 2; kl++) {
            unsigned klen = kl ? 32 : 16;
            memcpy(key, f + off, klen);
            kdf(key, klen, ctx);
            uint8_t eiv[16], div[16];
            void (*Ec)(void*, void*, void*) = (void(*)(void*,void*,void*))(0x5964B0ULL+DELTA);
            for (int v = 0; v < 6; v++) {
                Ec(eiv, ivs[v], ctx);
                Dc(div, ivs[v], ctx);
                for (int b = 0; b < 4; b++) {
                    uint8_t pt[16];
                    int modes = 4;
                    for (int m = 0; m < modes; m++) {
                        for (int j = 0; j < 16; j++) {
                            switch (m) {
                                case 0: pt[j] = dt[j] ^ ivs[v][j]; break;   // needs dt=D(c) per blob
                                case 1: pt[j] = cts[b][j] ^ eiv[j]; break;
                                case 2: pt[j] = cts[b][j] ^ div[j]; break;
                                case 3: pt[j] = dt[j] ^ ivs[v][j]; break;   // E(c)^iv, reuse dt slot after recompute below
                            }
                        }
                        if (m == 0) { Dc(dt, cts[b], ctx); for (int j = 0; j < 16; j++) pt[j] = dt[j] ^ ivs[v][j]; }
                        if (m == 3) { Ec(dt, cts[b], ctx); for (int j = 0; j < 16; j++) pt[j] = dt[j] ^ ivs[v][j]; }
                        int score = printable(pt, 16);
                        // strict: all bytes printable-or-NUL, first char alpha/_/
                        if (score == 16 && (pt[0]==0 || (pt[0]>=65&&pt[0]<91)||(pt[0]>=97&&pt[0]<123)||pt[0]=='/'||pt[0]=='_')) {
                            printf("HIT key=0x%lx len=%d blob=0x%lx iv=%d mode=%d: |",
                                   off, klen, blobs[b], v, m);
                            for (int j = 0; j < 16; j++) { uint8_t c = pt[j]; printf("%c", (c>=32&&c<127)?c:'.'); }
                            printf("|\n");
                            hits++;
                        }
                    }
                }
            }
        }
    }
    fprintf(stderr, "scan done, hits=%d\n", hits);
    return 0;
}
