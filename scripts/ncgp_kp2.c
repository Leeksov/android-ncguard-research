// Known-plaintext test: use the binary's own CBC-encrypt (sub_597774) to
// check whether rodata string blobs were produced with key@0x15FF20/IV@0x160860.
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
    void *heap = mmap(NULL, 0x400000, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0);
    uint8_t *key = heap, *ctx = heap+0x1000, *ivbuf = heap+0x2000, *pt = heap+0x10000, *ct = heap+0x300000;

    void (*kdf)(void*, unsigned, void*) = (void(*)(void*,unsigned,void*))(0x596328ULL+DELTA);
    void (*cbcenc)(void*, void*, unsigned, void*, void*) = (void(*)(void*,void*,unsigned,void*,void*))(0x597774ULL+DELTA);
    void (*D)(void*, void*, void*) = (void(*)(void*,void*,void*))(0x596D58ULL+DELTA);

    uint8_t k32[32]; memcpy(k32, f + 0x15FF20, 32);
    memcpy(key, k32, 32);
    uint8_t iv[16]; memcpy(iv, f + 0x160860, 16);
    memcpy(ivbuf, iv, 16);
    kdf(key, 32, ctx);

    const char *guess = "com/ncsoft/ncgp/NCGPDexLoader";
    unsigned L = ((strlen(guess)+1 + 15) & ~15u);
    memset(pt, 0, L); memcpy(pt, guess, strlen(guess)+1);
    memset(ct, 0, L);
    cbcenc(ct, pt, L, ivbuf, ctx);
    printf("enc(%s) =\n  ", guess);
    for (unsigned j = 0; j < L; j++) printf("%02x", ct[j]);
    printf("\nrodata  =\n  ");
    for (int j = 0; j < 32; j++) printf("%02x", f[0x1936F8 + j]);
    printf("\n");

    // single-block known plaintexts vs thread-name blobs
    const char *names[4] = {0};
    unsigned long noff[4] = {0x15FBD0, 0x15F880, 0x15F890, 0x1609A0};
    for (int i = 0; i < 4; i++) {
        // try common thread names
    }
    const char *cands[8] = {"NCGuard", "ncgp", "NCGP", "libncgp", "ncguard", "thread", "worker", "main"};
    for (int ci = 0; ci < 8; ci++) {
        memset(pt, 0, 16); memcpy(pt, cands[ci], strlen(cands[ci]));
        cbcenc(ct, pt, 16, ivbuf, ctx);
        for (int i = 0; i < 4; i++) {
            if (memcmp(ct, f + noff[i], 16) == 0)
                printf("MATCH: \"%s\" -> blob 0x%lx\n", cands[ci], noff[i]);
        }
    }
    // and the reverse: decrypt each thread-name blob with manual CBC-D
    for (int i = 0; i < 4; i++) {
        memcpy(ct, f + noff[i], 16);
        uint8_t dt[16];
        D(dt, ct, ctx);
        for (int j = 0; j < 16; j++) dt[j] ^= iv[j];
        printf("CBCdec(0x%lx) = ", noff[i]);
        for (int j = 0; j < 16; j++) printf("%02x", dt[j]);
        printf("  |");
        for (int j = 0; j < 16; j++) { uint8_t c = dt[j]; printf("%c", (c>=32&&c<127)?c:'.'); }
        printf("|\n");
    }
    return 0;
}
