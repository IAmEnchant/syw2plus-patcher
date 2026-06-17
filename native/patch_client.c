/*
 * patch_client.exe - HQ Client Binary Patcher (standalone, no dependencies)
 *
 * Patches:
 *   1) Chat target: NOP out hardcoded IP overwrite + replace host string
 *   2) Lobby count: redirect to code cave for live user count display
 *
 * Usage:
 *   patch_client.exe [options] <exe_path>
 *
 * Options:
 *   --server-ip <ip>        IPv4 address for chat server
 *   --server-host <host>    Hostname for chat server
 *   --preserve-chat-domain  Keep original chat.hqteam.net
 *   --mode all|chat|lobby   Select patch set (default: all)
 *   --unpatch               Restore original bytes
 *
 * Compile: gcc -o patch_client.exe patch_client.c
 *          cl patch_client.c /Fe:patch_client.exe
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── Chat overwrite patch ──
 * A 38-byte inline memcpy that stamps a hardcoded chat IP string over the
 * DNS-resolved host. NOPing it out lets normal DNS resolution take effect. */
#define CHAT_PATCH_OFFSET  0x00053BB0
#define CHAT_PATCH_SIZE    38

static const unsigned char chat_patch_original[CHAT_PATCH_SIZE] = {
    0xBF,0x84,0x0C,0x4F,0x00,  /* mov edi, 004F0C84 */
    0x83,0xC9,0xFF,              /* or ecx, FFFFFFFF */
    0x33,0xC0,                   /* xor eax, eax */
    0x8D,0x54,0x24,0x0C,        /* lea edx, [esp+0C] */
    0xF2,0xAE,                   /* repne scasb */
    0xF7,0xD1,                   /* not ecx */
    0x2B,0xF9,                   /* sub edi, ecx */
    0x8B,0xC1,                   /* mov eax, ecx */
    0x8B,0xF7,                   /* mov esi, edi */
    0x8B,0xFA,                   /* mov edi, edx */
    0xC1,0xE9,0x02,              /* shr ecx, 02 */
    0xF3,0xA5,                   /* rep movsd */
    0x8B,0xC8,                   /* mov ecx, eax */
    0x83,0xE1,0x03,              /* and ecx, 03 */
    0xF3,0xA4                    /* rep movsb */
};

/* Chat host string */
#define CHAT_HOST_OFFSET   0x000F0C94
#define CHAT_HOST_SIZE     16
static const char CHAT_HOST_ORIGINAL[CHAT_HOST_SIZE] = "chat.hqteam.net";

/* ── Lobby count patch ── */
#define LOBBY_SITE_OFFSET   0x0005EE6A
#define LOBBY_SITE_SIZE     6
#define LOBBY_SITE_RETURN   0x0005EE70  /* next instruction after site */
#define LOBBY_CALL_TARGET   0x0005B390  /* FUN_0045b390 file offset */
#define LOBBY_CAVE_DEFAULT  0x000E4AE5
#define LOBBY_CAVE_SIZE     21

static const unsigned char lobby_site_original[LOBBY_SITE_SIZE] = {
    0x8B,0x15,0x28,0xB5,0xC4,0x00
};

static void write_int32_le(unsigned char *buf, int offset, int val) {
    buf[offset]     = (unsigned char)(val & 0xFF);
    buf[offset + 1] = (unsigned char)((val >> 8) & 0xFF);
    buf[offset + 2] = (unsigned char)((val >> 16) & 0xFF);
    buf[offset + 3] = (unsigned char)((val >> 24) & 0xFF);
}

static int read_int32_le(const unsigned char *buf, int offset) {
    return (int)(buf[offset]
        | (buf[offset + 1] << 8)
        | (buf[offset + 2] << 16)
        | (buf[offset + 3] << 24));
}

static void build_lobby_cave_code(unsigned char *out, long cave_off) {
    out[0] = 0x51;                                      /* push ecx */
    out[1] = 0x50;                                      /* push eax */
    out[2] = 0xB9; out[3] = 0x48; out[4] = 0x2B;      /* mov ecx, 0x00C52B48 */
    out[5] = 0xC5; out[6] = 0x00;
    out[7] = 0xE8;                                      /* call FUN_0045b390 */
    write_int32_le(out, 8, (int)(LOBBY_CALL_TARGET - (cave_off + 12)));
    out[12] = 0x8B; out[13] = 0xD0;                    /* mov edx, eax */
    out[14] = 0x58;                                     /* pop eax */
    out[15] = 0x59;                                     /* pop ecx */
    out[16] = 0xE9;                                     /* jmp back */
    write_int32_le(out, 17, (int)(LOBBY_SITE_RETURN - (cave_off + 21)));
}

static void build_site_jmp(unsigned char *out, long cave_off) {
    out[0] = 0xE9;
    write_int32_le(out, 1, (int)(cave_off - (LOBBY_SITE_OFFSET + 5)));
    out[5] = 0x90;
}

/* ── Helpers ── */

static unsigned char *file_data = NULL;
static long file_size = 0;

/* Find last (highest address) run of >= size consecutive zero bytes,
   searching only within executable PE sections. */
static long find_code_cave(int size) {
    long best = -1;
    if (file_size < 0x40) return -1;

    long e_lfanew = (long)(file_data[0x3C] | (file_data[0x3D] << 8)
                    | (file_data[0x3E] << 16) | (file_data[0x3F] << 24));
    if (e_lfanew + 24 > file_size) return -1;

    int num_sections = file_data[e_lfanew+6] | (file_data[e_lfanew+7] << 8);
    int opt_size = file_data[e_lfanew+24] | (file_data[e_lfanew+25] << 8);
    long sec_start = e_lfanew + 4 + 20 + opt_size;

    for (int si = 0; si < num_sections; si++) {
        long s = sec_start + si * 40;
        if (s + 40 > file_size) break;
        unsigned int raw_size = (unsigned int)(file_data[s+16] | (file_data[s+17]<<8)
                                | (file_data[s+18]<<16) | (file_data[s+19]<<24));
        unsigned int raw_ptr  = (unsigned int)(file_data[s+20] | (file_data[s+21]<<8)
                                | (file_data[s+22]<<16) | (file_data[s+23]<<24));
        unsigned int chars    = (unsigned int)(file_data[s+36] | (file_data[s+37]<<8)
                                | (file_data[s+38]<<16) | (file_data[s+39]<<24));
        if (!(chars & 0x20000000)) continue; /* IMAGE_SCN_MEM_EXECUTE */

        long sec_end = (long)raw_ptr + raw_size;
        if (sec_end > file_size) sec_end = file_size;
        int run = 0;
        for (long i = (long)raw_ptr; i < sec_end; i++) {
            if (file_data[i] == 0) {
                run++;
                if (run >= size) best = i - size + 1;
            } else {
                run = 0;
            }
        }
    }
    return best;
}

static int load_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "ERROR: Cannot open %s\n", path);
        return -1;
    }
    fseek(f, 0, SEEK_END);
    file_size = ftell(f);
    fseek(f, 0, SEEK_SET);
    file_data = (unsigned char *)malloc(file_size);
    if (!file_data) {
        fclose(f);
        fprintf(stderr, "ERROR: Out of memory\n");
        return -1;
    }
    if ((long)fread(file_data, 1, file_size, f) != file_size) {
        fclose(f);
        fprintf(stderr, "ERROR: Failed to read %s\n", path);
        free(file_data);
        file_data = NULL;
        return -1;
    }
    fclose(f);
    return 0;
}

static void clear_pe_checksum(void) {
    if (file_size < 0x40) return;
    long e_lfanew = (long)(file_data[0x3C] | (file_data[0x3D] << 8)
                    | (file_data[0x3E] << 16) | (file_data[0x3F] << 24));
    long cs_off = e_lfanew + 4 + 20 + 64;
    if (cs_off + 4 <= file_size) {
        file_data[cs_off] = file_data[cs_off+1] = 0;
        file_data[cs_off+2] = file_data[cs_off+3] = 0;
    }
}

static int save_file(const char *path) {
    clear_pe_checksum();
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "ERROR: Cannot write %s\n", path);
        return -1;
    }
    if ((long)fwrite(file_data, 1, file_size, f) != file_size) {
        fclose(f);
        fprintf(stderr, "ERROR: Failed to write %s\n", path);
        return -1;
    }
    fclose(f);
    return 0;
}

static int check_offset(long offset, int size) {
    if (offset + size > file_size) {
        fprintf(stderr, "ERROR: Offset 0x%lX + %d exceeds file size %ld\n",
                offset, size, file_size);
        return -1;
    }
    return 0;
}

static int mem_is_all(const unsigned char *p, unsigned char val, int n) {
    for (int i = 0; i < n; i++)
        if (p[i] != val) return 0;
    return 1;
}

static void print_hex(const unsigned char *p, int n) {
    for (int i = 0; i < n; i++)
        fprintf(stderr, "%02X", p[i]);
}

/* backup: copy file to .exe.bak if it doesn't already exist */
static void ensure_backup(const char *path) {
    char bak[1024];
    size_t len = strlen(path);

    /* Build backup path: replace .exe with .exe.bak, or append .bak */
    if (len + 5 >= sizeof(bak)) return;
    snprintf(bak, sizeof(bak), "%s.bak", path);

    FILE *f = fopen(bak, "rb");
    if (f) {
        fclose(f);
        return; /* backup already exists */
    }

    f = fopen(path, "rb");
    if (!f) return;
    FILE *out = fopen(bak, "wb");
    if (!out) { fclose(f); return; }

    unsigned char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        fwrite(buf, 1, n, out);
    fclose(f);
    fclose(out);
    printf("Backup: %s\n", bak);
}

/* ── IPv4 validation ── */
static int validate_ipv4(const char *s) {
    int pos = 0;
    char tmp[64];
    if (!s || strlen(s) >= sizeof(tmp)) return 0;
    strncpy(tmp, s, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';

    /* Trim leading/trailing spaces */
    char *p = tmp;
    while (*p == ' ') p++;
    char *end = p + strlen(p) - 1;
    while (end > p && *end == ' ') *end-- = '\0';

    char *tok = strtok(p, ".");
    while (tok && pos < 4) {
        char *ep;
        long val = strtol(tok, &ep, 10);
        if (*ep != '\0' || val < 0 || val > 255) return 0;
        pos++;
        tok = strtok(NULL, ".");
    }
    return (pos == 4 && !tok) ? 1 : 0;
}

/* ── Chat patch ── */

static int patch_chat_target(const char *host_value) {
    /* host_value: NULL = keep original, non-NULL = new host/ip */
    if (check_offset(CHAT_PATCH_OFFSET, CHAT_PATCH_SIZE) < 0) return -1;
    if (check_offset(CHAT_HOST_OFFSET, CHAT_HOST_SIZE) < 0) return -1;

    unsigned char *patch_cur = file_data + CHAT_PATCH_OFFSET;
    unsigned char nop_block[CHAT_PATCH_SIZE];
    memset(nop_block, 0x90, CHAT_PATCH_SIZE);

    if (memcmp(patch_cur, chat_patch_original, CHAT_PATCH_SIZE) == 0) {
        memset(patch_cur, 0x90, CHAT_PATCH_SIZE);
        printf("Patched chat overwrite block at 0x%X (%d bytes)\n",
               CHAT_PATCH_OFFSET, CHAT_PATCH_SIZE);
    } else if (memcmp(patch_cur, nop_block, CHAT_PATCH_SIZE) == 0) {
        printf("Chat overwrite block already patched\n");
    } else {
        fprintf(stderr, "ERROR: Unexpected bytes at chat patch offset 0x%X: ",
                CHAT_PATCH_OFFSET);
        print_hex(patch_cur, CHAT_PATCH_SIZE);
        fprintf(stderr, "\n");
        return -1;
    }

    /* Build target host bytes */
    unsigned char target[CHAT_HOST_SIZE];
    if (host_value == NULL) {
        memcpy(target, CHAT_HOST_ORIGINAL, CHAT_HOST_SIZE);
    } else {
        size_t hlen = strlen(host_value);
        if (hlen >= CHAT_HOST_SIZE) {
            fprintf(stderr, "ERROR: Chat host too long (%d chars max)\n",
                    CHAT_HOST_SIZE - 1);
            return -1;
        }
        memset(target, 0, CHAT_HOST_SIZE);
        memcpy(target, host_value, hlen);
    }

    unsigned char *host_cur = file_data + CHAT_HOST_OFFSET;
    if (memcmp(host_cur, CHAT_HOST_ORIGINAL, CHAT_HOST_SIZE) != 0 &&
        memcmp(host_cur, target, CHAT_HOST_SIZE) != 0) {
        /* Allow if it's a previously patched value (null-terminated in the slot) */
        int ok = 0;
        for (int i = 0; i < CHAT_HOST_SIZE; i++) {
            if (host_cur[i] == 0) { ok = 1; break; }
        }
        if (!ok) {
            fprintf(stderr, "ERROR: Unexpected bytes at chat host offset 0x%X: ",
                    CHAT_HOST_OFFSET);
            print_hex(host_cur, CHAT_HOST_SIZE);
            fprintf(stderr, "\n");
            return -1;
        }
    }

    if (memcmp(host_cur, target, CHAT_HOST_SIZE) != 0) {
        memcpy(host_cur, target, CHAT_HOST_SIZE);
        if (host_value == NULL)
            printf("Restored chat host string at 0x%X -> chat.hqteam.net\n",
                   CHAT_HOST_OFFSET);
        else
            printf("Patched chat host string at 0x%X -> %s\n",
                   CHAT_HOST_OFFSET, host_value);
    } else {
        if (host_value == NULL)
            printf("Chat host string already set to chat.hqteam.net\n");
        else
            printf("Chat host string already set to %s\n", host_value);
    }
    return 0;
}

static int unpatch_chat_target(void) {
    if (check_offset(CHAT_PATCH_OFFSET, CHAT_PATCH_SIZE) < 0) return -1;
    if (check_offset(CHAT_HOST_OFFSET, CHAT_HOST_SIZE) < 0) return -1;

    unsigned char *patch_cur = file_data + CHAT_PATCH_OFFSET;
    unsigned char nop_block[CHAT_PATCH_SIZE];
    memset(nop_block, 0x90, CHAT_PATCH_SIZE);

    if (memcmp(patch_cur, nop_block, CHAT_PATCH_SIZE) == 0) {
        memcpy(patch_cur, chat_patch_original, CHAT_PATCH_SIZE);
        printf("Restored chat overwrite block at 0x%X\n", CHAT_PATCH_OFFSET);
    } else if (memcmp(patch_cur, chat_patch_original, CHAT_PATCH_SIZE) == 0) {
        printf("Chat overwrite block already original\n");
    } else {
        fprintf(stderr, "ERROR: Unexpected bytes at chat patch offset 0x%X: ",
                CHAT_PATCH_OFFSET);
        print_hex(patch_cur, CHAT_PATCH_SIZE);
        fprintf(stderr, "\n");
        return -1;
    }

    unsigned char *host_cur = file_data + CHAT_HOST_OFFSET;
    if (memcmp(host_cur, CHAT_HOST_ORIGINAL, CHAT_HOST_SIZE) == 0) {
        printf("Chat host string already original\n");
    } else {
        memcpy(host_cur, CHAT_HOST_ORIGINAL, CHAT_HOST_SIZE);
        printf("Restored chat host string at 0x%X\n", CHAT_HOST_OFFSET);
    }
    return 0;
}

/* ── Lobby count patch ── */

static int patch_lobby_count(void) {
    if (check_offset(LOBBY_SITE_OFFSET, LOBBY_SITE_SIZE) < 0) return -1;

    unsigned char *site_cur = file_data + LOBBY_SITE_OFFSET;

    /* Check if already patched: site is E9 xx xx xx xx 90 */
    if (site_cur[0] == 0xE9 && site_cur[5] == 0x90) {
        int rel = read_int32_le(site_cur, 1);
        long existing_cave = LOBBY_SITE_OFFSET + 5 + rel;
        if (check_offset(existing_cave, LOBBY_CAVE_SIZE) == 0) {
            unsigned char expected[LOBBY_CAVE_SIZE];
            build_lobby_cave_code(expected, existing_cave);
            if (memcmp(file_data + existing_cave, expected, LOBBY_CAVE_SIZE) == 0) {
                printf("Lobby count patch already applied (cave 0x%lX)\n", existing_cave);
                return 0;
            }
        }
    }

    /* Site must be original */
    if (memcmp(site_cur, lobby_site_original, LOBBY_SITE_SIZE) != 0) {
        fprintf(stderr, "ERROR: Unexpected bytes at lobby patch offset 0x%X: ",
                LOBBY_SITE_OFFSET);
        print_hex(site_cur, LOBBY_SITE_SIZE);
        fprintf(stderr, "\n");
        return -1;
    }

    /* Find a code cave: try default first, then scan */
    long cave_off = -1;
    if (check_offset(LOBBY_CAVE_DEFAULT, LOBBY_CAVE_SIZE) == 0 &&
        mem_is_all(file_data + LOBBY_CAVE_DEFAULT, 0x00, LOBBY_CAVE_SIZE)) {
        cave_off = LOBBY_CAVE_DEFAULT;
    } else {
        printf("Default cave 0x%X occupied, scanning for free region...\n",
               LOBBY_CAVE_DEFAULT);
        cave_off = find_code_cave(LOBBY_CAVE_SIZE);
    }
    if (cave_off < 0) {
        fprintf(stderr, "ERROR: No suitable code cave found\n");
        return -1;
    }

    unsigned char cave_code[LOBBY_CAVE_SIZE];
    build_lobby_cave_code(cave_code, cave_off);
    unsigned char site_jmp[LOBBY_SITE_SIZE];
    build_site_jmp(site_jmp, cave_off);

    memcpy(file_data + cave_off, cave_code, LOBBY_CAVE_SIZE);
    memcpy(site_cur, site_jmp, LOBBY_SITE_SIZE);
    printf("Patched lobby code cave at 0x%lX\n", cave_off);
    printf("Patched lobby redirect at 0x%X -> 0x%lX\n", LOBBY_SITE_OFFSET, cave_off);
    return 0;
}

static int unpatch_lobby_count(void) {
    if (check_offset(LOBBY_SITE_OFFSET, LOBBY_SITE_SIZE) < 0) return -1;

    unsigned char *site_cur = file_data + LOBBY_SITE_OFFSET;

    /* Already original? */
    if (memcmp(site_cur, lobby_site_original, LOBBY_SITE_SIZE) == 0) {
        printf("Lobby count patch already original\n");
        return 0;
    }

    /* Site must be our jmp+nop pattern */
    if (site_cur[0] != 0xE9 || site_cur[5] != 0x90) {
        fprintf(stderr, "ERROR: Unexpected bytes at lobby patch offset 0x%X: ",
                LOBBY_SITE_OFFSET);
        print_hex(site_cur, LOBBY_SITE_SIZE);
        fprintf(stderr, "\n");
        return -1;
    }

    /* Follow the jmp to find the cave */
    int rel = read_int32_le(site_cur, 1);
    long cave_off = LOBBY_SITE_OFFSET + 5 + rel;
    if (check_offset(cave_off, LOBBY_CAVE_SIZE) < 0) return -1;

    /* Verify it's our code */
    unsigned char expected[LOBBY_CAVE_SIZE];
    build_lobby_cave_code(expected, cave_off);
    if (memcmp(file_data + cave_off, expected, LOBBY_CAVE_SIZE) != 0) {
        fprintf(stderr, "ERROR: Unexpected bytes at cave offset 0x%lX: ", cave_off);
        print_hex(file_data + cave_off, LOBBY_CAVE_SIZE);
        fprintf(stderr, "\n");
        return -1;
    }

    memcpy(site_cur, lobby_site_original, LOBBY_SITE_SIZE);
    memset(file_data + cave_off, 0x00, LOBBY_CAVE_SIZE);
    printf("Restored lobby redirect at 0x%X\n", LOBBY_SITE_OFFSET);
    printf("Restored lobby code cave at 0x%lX\n", cave_off);
    return 0;
}

/* ── Usage ── */

static void usage(const char *prog) {
    printf("Usage: %s [options] <exe_path>\n\n", prog);
    printf("  <exe_path>  Path to the client executable to patch (required).\n\n");
    printf("Options:\n");
    printf("  --server-ip <ip>        IPv4 address for chat server\n");
    printf("  --server-host <host>    Hostname for chat server\n");
    printf("  --preserve-chat-domain  Keep original chat.hqteam.net\n");
    printf("  --mode all|chat|lobby   Select patch set (default: all)\n");
    printf("  --unpatch               Restore original bytes\n");
    printf("  --help                  Show this help\n");
}

/* ── Main ── */

int main(int argc, char *argv[]) {
    const char *exe_path = NULL;
    const char *server_ip = NULL;
    const char *server_host = NULL;
    int preserve_chat_domain = 0;
    int do_unpatch = 0;
    int mode = 0; /* 0=all, 1=chat, 2=lobby */

    /* Parse args */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--server-ip") == 0) {
            if (++i >= argc) { fprintf(stderr, "ERROR: --server-ip requires a value\n"); return 1; }
            server_ip = argv[i];
        } else if (strcmp(argv[i], "--server-host") == 0) {
            if (++i >= argc) { fprintf(stderr, "ERROR: --server-host requires a value\n"); return 1; }
            server_host = argv[i];
        } else if (strcmp(argv[i], "--preserve-chat-domain") == 0) {
            preserve_chat_domain = 1;
        } else if (strcmp(argv[i], "--unpatch") == 0) {
            do_unpatch = 1;
        } else if (strcmp(argv[i], "--mode") == 0) {
            if (++i >= argc) { fprintf(stderr, "ERROR: --mode requires a value\n"); return 1; }
            if (strcmp(argv[i], "all") == 0) mode = 0;
            else if (strcmp(argv[i], "chat") == 0) mode = 1;
            else if (strcmp(argv[i], "lobby") == 0) mode = 2;
            else { fprintf(stderr, "ERROR: --mode must be all, chat, or lobby\n"); return 1; }
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ERROR: Unknown option: %s\n", argv[i]);
            return 1;
        } else {
            exe_path = argv[i];
        }
    }

    /* A target file is required. */
    if (!exe_path) {
        fprintf(stderr, "ERROR: No target file given.\n\n");
        usage(argv[0]);
        return 1;
    }

    /* Resolve chat target */
    const char *chat_target = NULL;  /* NULL = keep original domain */
    if (!do_unpatch && mode != 2) {
        int chosen = (server_ip ? 1 : 0) + (server_host ? 1 : 0) + preserve_chat_domain;
        if (chosen > 1) {
            fprintf(stderr, "ERROR: Use only one of --server-ip, --server-host, or --preserve-chat-domain\n");
            return 1;
        }
        if (preserve_chat_domain) {
            chat_target = NULL;
        } else if (server_ip) {
            if (!validate_ipv4(server_ip)) {
                fprintf(stderr, "ERROR: Invalid IPv4 address: %s\n", server_ip);
                return 1;
            }
            chat_target = server_ip;
        } else if (server_host) {
            chat_target = server_host;
        } else {
            /* Interactive prompt */
            static char input_buf[256];
            printf("Chat target (IPv4 or hostname, blank keeps chat.hqteam.net): ");
            fflush(stdout);
            if (fgets(input_buf, sizeof(input_buf), stdin)) {
                /* Trim newline and spaces */
                char *s = input_buf;
                while (*s == ' ') s++;
                char *e = s + strlen(s) - 1;
                while (e >= s && (*e == '\n' || *e == '\r' || *e == ' ')) *e-- = '\0';
                if (*s) {
                    /* Shift trimmed string to start of buffer */
                    if (s != input_buf) memmove(input_buf, s, strlen(s) + 1);
                    chat_target = input_buf;
                }
            }
        }
    }

    /* Load file */
    if (load_file(exe_path) < 0) return 1;

    printf("Target: %s\n", exe_path);

    int result = 0;

    if (do_unpatch) {
        if (mode == 0 || mode == 1) {
            if (unpatch_chat_target() < 0) result = 1;
        }
        if (result == 0 && (mode == 0 || mode == 2)) {
            if (unpatch_lobby_count() < 0) result = 1;
        }
    } else {
        ensure_backup(exe_path);
        if (mode == 0 || mode == 1) {
            if (patch_chat_target(chat_target) < 0) result = 1;
        }
        if (result == 0 && (mode == 0 || mode == 2)) {
            if (patch_lobby_count() < 0) result = 1;
        }
    }

    if (result == 0) {
        if (save_file(exe_path) < 0) result = 1;
    }

    free(file_data);
    return result;
}
