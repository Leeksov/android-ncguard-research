// Try NCGP custom-cipher decrypt combos against packed .dat containers.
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

static uint8_t *g_img;
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s libncgp.so target.dat\n", argv[0]); return 1; }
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
    void *heap = mmap(NULL, 0x400000, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0);
    uint8_t *key = heap, *ctx = heap+0x1000, *ivbuf = heap+0x2000, *in = heap+0x10000, *out = heap+0x300000;
    void (*kdf)(void*, unsigned, void*) = (void(*)(void*,unsigned,void*))(0x596328ULL+DELTA);
    void (*cbc)(void*, void*, unsigned, void*, void*) = (void(*)(void*,void*,unsigned,void*,void*))(0x5978D4ULL+DELTA);
    void (*ecb)(void*, void*, void*) = (void(*)(void*,void*,void*))(0x596D58ULL+DELTA);
    void (*enc)(void*, void*, void*) = (void(*)(void*,void*,void*))(0x5964B0ULL+DELTA);

    int tfd = open(argv[2], O_RDONLY); struct stat tst; fstat(tfd, &tst);
    uint8_t *tf = mmap(NULL, tst.st_size, PROT_READ, MAP_PRIVATE, tfd, 0);
    fprintf(stderr, "target size = %lld (mod16=%lld)\n", (long long)tst.st_size, (long long)tst.st_size % 16);

    // key candidates from libncgp rodata
    uint8_t k32[32]; memcpy(k32, f + 0x15FF20, 32);
    uint8_t iv_embed[16]; memcpy(iv_embed, f + 0x160860, 16);

    unsigned klen = 32;
    kdf(k32, klen, ctx);

    const char *names_iv[] = {"zeroIV", "fileIV(0..15)", "embeddedIV"};
    uint8_t zeroiv[16] = {0};
    for (int ivm = 0; ivm < 3; ivm++) {
        uint8_t *ivp = ivm == 0 ? zeroiv : ivm == 1 ? tf : iv_embed;
        memcpy(ivbuf, ivp, 16);
        for (int dir = 0; dir < 2; dir++) {
            void (*bf)(void*, void*, void*) = dir ? enc : ecb;
            // CBC over first 64 bytes (blk by blk, backwards chaining like sub_5978D4 does)
            memcpy(in, tf, 64);
            uint8_t tmp[64]; memcpy(tmp, tf, 64);
            // manual CBC using raw block fn: pt_i = D(c_i) ^ c_{i-1}
            for (int b = 0; b < 4; b++) {
                bf(out + 16*b, tmp + 16*b, ctx);
                uint8_t *x = b == 0 ? ivbuf : tmp + 16*(b-1);
                for (int j = 0; j < 16; j++) out[16*b+j] ^= x[j];
            }
            printf("%s dir=%s off0: ", names_iv[ivm], dir ? "ENC" : "DEC");
            for (int j = 0; j < 48; j++) printf("%02x", out[j]);
            printf("  |");
            for (int j = 0; j < 48; j++) { uint8_t c = out[j]; printf("%c", (c>=32&&c<127)?c:'.'); }
            printf("\n");
        }
    }
    return 0;
}
