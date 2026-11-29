#include <android/log.h>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include "zygisk.hpp"

#define LOG_TAG "ArtFinalPatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static constexpr const char *FALLBACK_CFG_PATH = "/data/adb/modules/art_final_patch_test/target.txt";
static constexpr const char *LIBART_PATH = "/apex/com.android.art/lib64/libart.so";

using lzma_ret_t = int;
static constexpr lzma_ret_t LZMA_OK_VAL = 0;
static constexpr lzma_ret_t LZMA_BUF_ERROR_VAL = 10;

using lzma_stream_buffer_decode_fn = lzma_ret_t (*)(
    uint64_t *memlimit,
    uint32_t flags,
    const void *allocator,
    const uint8_t *in,
    size_t *in_pos,
    size_t in_size,
    uint8_t *out,
    size_t *out_pos,
    size_t out_size
);

static std::string trim_str(const std::string &s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

static std::string read_target_package(zygisk::Api *api) {
    int fd = -1;
    int dirfd = api->getModuleDir();
    if (dirfd >= 0) {
        fd = openat(dirfd, "target.txt", O_RDONLY);
        close(dirfd);
    }
    if (fd < 0) {
        fd = open(FALLBACK_CFG_PATH, O_RDONLY);
    }
    if (fd < 0) {
        return "";
    }

    char buf[256] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return "";
    }
    return trim_str(std::string(buf, static_cast<size_t>(n)));
}

static uintptr_t get_module_base(const char *target_path) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), maps)) {
        uintptr_t start = 0, end = 0, offset = 0;
        char perms[8] = {0};
        char path[256] = {0};
        if (sscanf(line, "%lx-%lx %7s %lx %*s %*s %255s", &start, &end, perms, &offset, path) == 5) {
            if (strcmp(path, target_path) == 0 && offset == 0) {
                base = start;
                break;
            }
        }
    }
    fclose(maps);
    return base;
}

struct SymMatch {
    std::string name;
    uintptr_t rel_addr;
};

static void scan_elf_symtabs(const uint8_t *data, size_t size, uintptr_t min_vaddr, std::vector<SymMatch> &out) {
    if (size < sizeof(Elf64_Ehdr)) return;
    const auto *ehdr = reinterpret_cast<const Elf64_Ehdr *>(data);
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS64) return;
    if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0) return;
    if (ehdr->e_shoff + static_cast<uint64_t>(ehdr->e_shnum) * sizeof(Elf64_Shdr) > size) return;

    const auto *shdrs = reinterpret_cast<const Elf64_Shdr *>(data + ehdr->e_shoff);
    for (int i = 0; i < ehdr->e_shnum; ++i) {
        if (shdrs[i].sh_type == SHT_SYMTAB || shdrs[i].sh_type == SHT_DYNSYM) {
            if (shdrs[i].sh_link >= ehdr->e_shnum) continue;
            const auto &sym_sec = shdrs[i];
            const auto &str_sec = shdrs[sym_sec.sh_link];
            if (sym_sec.sh_offset + sym_sec.sh_size > size) continue;
            if (str_sec.sh_offset + str_sec.sh_size > size) continue;

            const auto *syms = reinterpret_cast<const Elf64_Sym *>(data + sym_sec.sh_offset);
            const char *strtab = reinterpret_cast<const char *>(data + str_sec.sh_offset);
            size_t count = sym_sec.sh_size / sizeof(Elf64_Sym);
            for (size_t j = 0; j < count; ++j) {
                if (syms[j].st_value != 0 && syms[j].st_name < str_sec.sh_size) {
                    const char *sname = strtab + syms[j].st_name;
                    if (strstr(sname, "EnsureModifiable") != nullptr) {
                        out.push_back({sname, static_cast<uintptr_t>(syms[j].st_value - min_vaddr)});
                    }
                }
            }
        }
    }
}

static bool decompress_gnu_debugdata(const uint8_t *comp_data, size_t comp_size, std::vector<uint8_t> &decompressed) {
    const char *lzma_paths[] = {
        "liblzma.so",
        "/system/lib64/liblzma.so",
        "/apex/com.android.runtime/lib64/liblzma.so"
    };
    void *handle = nullptr;
    for (const char *p : lzma_paths) {
        handle = dlopen(p, RTLD_NOW);
        if (handle) break;
    }
    if (!handle) {
        LOGE("dlopen liblzma.so failed: %s", dlerror());
        return false;
    }

    auto decode_fn = reinterpret_cast<lzma_stream_buffer_decode_fn>(
        dlsym(handle, "lzma_stream_buffer_decode")
    );
    if (!decode_fn) {
        LOGE("dlsym lzma_stream_buffer_decode failed");
        dlclose(handle);
        return false;
    }

    size_t out_cap = 8 * 1024 * 1024; // 8 MB initial capacity
    for (int attempt = 0; attempt < 3; ++attempt) {
        decompressed.resize(out_cap);
        uint64_t memlimit = UINT64_MAX;
        size_t in_pos = 0;
        size_t out_pos = 0;
        lzma_ret_t ret = decode_fn(
            &memlimit, 0, nullptr,
            comp_data, &in_pos, comp_size,
            decompressed.data(), &out_pos, decompressed.size()
        );
        if (ret == LZMA_OK_VAL) {
            decompressed.resize(out_pos);
            dlclose(handle);
            LOGI("Decompressed .gnu_debugdata: %zu -> %zu bytes", comp_size, out_pos);
            return true;
        }
        if (ret == LZMA_BUF_ERROR_VAL) {
            out_cap *= 2;
            continue;
        }
        LOGE("lzma_stream_buffer_decode failed with code %d", ret);
        break;
    }

    dlclose(handle);
    return false;
}

static std::vector<SymMatch> find_ensure_modifiable_offsets(const char *elf_path) {
    std::vector<SymMatch> matches;
    int fd = open(elf_path, O_RDONLY);
    if (fd < 0) {
        LOGE("Failed to open %s: %s", elf_path, strerror(errno));
        return matches;
    }

    struct stat st {};
    if (fstat(fd, &st) < 0 || st.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr))) {
        close(fd);
        return matches;
    }

    size_t file_size = static_cast<size_t>(st.st_size);
    void *map = mmap(nullptr, file_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        LOGE("mmap failed for %s: %s", elf_path, strerror(errno));
        return matches;
    }

    const auto *data = reinterpret_cast<const uint8_t *>(map);
    const auto *ehdr = reinterpret_cast<const Elf64_Ehdr *>(data);
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        munmap(map, file_size);
        return matches;
    }

    uintptr_t min_vaddr = UINTPTR_MAX;
    const auto *phdrs = reinterpret_cast<const Elf64_Phdr *>(data + ehdr->e_phoff);
    for (int i = 0; i < ehdr->e_phnum; ++i) {
        if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_vaddr) {
            min_vaddr = phdrs[i].p_vaddr;
        }
    }
    if (min_vaddr == UINTPTR_MAX) min_vaddr = 0;

    // 1. Check main ELF symbol tables first
    scan_elf_symtabs(data, file_size, min_vaddr, matches);

    // 2. Check compressed .gnu_debugdata section (used by Android APEX libart.so)
    if (matches.empty() && ehdr->e_shoff != 0 && ehdr->e_shstrndx < ehdr->e_shnum) {
        const auto *shdrs = reinterpret_cast<const Elf64_Shdr *>(data + ehdr->e_shoff);
        const auto &shstr_sec = shdrs[ehdr->e_shstrndx];
        if (shstr_sec.sh_offset + shstr_sec.sh_size <= file_size) {
            const char *shstrtab = reinterpret_cast<const char *>(data + shstr_sec.sh_offset);
            for (int i = 0; i < ehdr->e_shnum; ++i) {
                if (shdrs[i].sh_name < shstr_sec.sh_size) {
                    const char *sec_name = shstrtab + shdrs[i].sh_name;
                    if (strcmp(sec_name, ".gnu_debugdata") == 0 &&
                        shdrs[i].sh_offset + shdrs[i].sh_size <= file_size) {
                        std::vector<uint8_t> debug_elf;
                        if (decompress_gnu_debugdata(data + shdrs[i].sh_offset, shdrs[i].sh_size, debug_elf)) {
                            scan_elf_symtabs(debug_elf.data(), debug_elf.size(), min_vaddr, matches);
                        }
                        break;
                    }
                }
            }
        }
    }

    munmap(map, file_size);
    return matches;
}

static bool patch_return_true(uintptr_t addr) {
    if (addr == 0) return false;
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) page_size = 4096;

    uintptr_t page_start = addr & ~(static_cast<uintptr_t>(page_size) - 1);
    size_t offset_in_page = addr - page_start;
    size_t map_len = (offset_in_page + 8 > static_cast<size_t>(page_size))
                         ? static_cast<size_t>(page_size) * 2
                         : static_cast<size_t>(page_size);

    // Copy original executable page(s) into a buffer
    std::vector<uint8_t> backup(map_len);
    memcpy(backup.data(), reinterpret_cast<const void *>(page_start), map_len);

    // Replace file-backed mapping with anonymous RWX mapping to avoid SELinux execmod denial
    void *new_map = mmap(
        reinterpret_cast<void *>(page_start),
        map_len,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
        -1,
        0
    );
    if (new_map == MAP_FAILED) {
        LOGE("Anonymous mmap MAP_FIXED failed at 0x%lx: %s (errno=%d)", page_start, strerror(errno), errno);
        return false;
    }

    memcpy(new_map, backup.data(), map_len);

    // ARM64: mov w0, #1 (0x52800020) ; ret (0xd65f03c0)
    auto *code = reinterpret_cast<uint32_t *>(addr);
    code[0] = 0x52800020;
    code[1] = 0xd65f03c0;
    __builtin___clear_cache(reinterpret_cast<char *>(addr), reinterpret_cast<char *>(addr + 8));

    mprotect(new_map, map_len, PROT_READ | PROT_EXEC);
    return true;
}

class ArtFinalPatchModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api_ = api;
        this->env_ = env;
        LOGI("ArtFinalPatch v1.4 loaded in PID %d (uid=%d)", getpid(), getuid());
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!args->nice_name) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        std::string target = read_target_package(api_);
        if (target.empty()) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        bool matched = false;
        std::string matched_proc;
        const char *proc = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (proc) {
            size_t tlen = target.size();
            if (target == proc || (strncmp(proc, target.c_str(), tlen) == 0 && proc[tlen] == ':')) {
                matched = true;
                matched_proc = proc;
            }
            env_->ReleaseStringUTFChars(args->nice_name, proc);
        }

        if (!matched) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        LOGI("Matched target process: %s (uid=%d)", matched_proc.c_str(), getuid());

        uintptr_t base = get_module_base(LIBART_PATH);
        if (base == 0) {
            LOGE("Could not find libart.so base for %s", matched_proc.c_str());
            return;
        }

        auto offsets = find_ensure_modifiable_offsets(LIBART_PATH);
        if (offsets.empty()) {
            LOGE("No EnsureModifiable symbols found in %s", LIBART_PATH);
            return;
        }

        for (const auto &sym : offsets) {
            uintptr_t addr = base + sym.rel_addr;
            if (patch_return_true(addr)) {
                LOGI("Patched %s at 0x%lx in %s", sym.name.c_str(), addr, matched_proc.c_str());
            }
        }
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
};

REGISTER_ZYGISK_MODULE(ArtFinalPatchModule)
