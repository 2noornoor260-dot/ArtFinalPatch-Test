#include <android/log.h>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <sstream>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include "zygisk.hpp"

#define LOG_TAG "ArtFinalPatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static constexpr const char *MOD_DIR_FALLBACK = "/data/adb/modules/art_final_patch";
static constexpr const char *LIBART_PATH = "/apex/com.android.art/lib64/libart.so";

// AOSP external/lzma (7-Zip LZMA SDK) C ABI declarations
struct ISzAlloc {
    void *(*Alloc)(const ISzAlloc *p, size_t size);
    void (*Free)(const ISzAlloc *p, void *address);
};

static void *sz_alloc(const ISzAlloc *, size_t size) {
    return malloc(size);
}

static void sz_free(const ISzAlloc *, void *address) {
    free(address);
}

static constexpr ISzAlloc kStdAlloc = {sz_alloc, sz_free};

using CrcGenerateTableFn = void (*)();
using Crc64GenerateTableFn = void (*)();
using XzUnpackerConstructFn = void (*)(void *p, const ISzAlloc *alloc);
using XzUnpackerInitFn = void (*)(void *p);
using XzUnpackerFreeFn = void (*)(void *p);
using XzUnpackerCodeFn = int (*)(
    void *p,
    uint8_t *dest,
    size_t *destLen,
    const uint8_t *src,
    size_t *srcLen,
    int srcWasFinished,
    int finishMode,
    int *status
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

static int open_mod_file(zygisk::Api *api, const char *filename, int flags) {
    int fd = -1;
    int dirfd = api->getModuleDir();
    if (dirfd >= 0) {
        fd = openat(dirfd, filename, flags);
        close(dirfd);
    }
    if (fd < 0) {
        std::string full = std::string(MOD_DIR_FALLBACK) + "/" + filename;
        fd = open(full.c_str(), flags);
    }
    return fd;
}

static std::string read_file_from_mod(zygisk::Api *api, const char *filename, bool *opened_ok = nullptr) {
    int fd = open_mod_file(api, filename, O_RDONLY);
    if (fd < 0) {
        if (opened_ok) *opened_ok = false;
        return "";
    }
    if (opened_ok) *opened_ok = true;
    std::string out;
    char buf[1024];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return out;
}

static void record_auto_detected_pkg(zygisk::Api *api, const std::string &pkg) {
    std::string raw = read_file_from_mod(api, "detected.txt");
    if (!raw.empty()) {
        std::istringstream iss(raw);
        std::string line;
        while (std::getline(iss, line)) {
            if (trim_str(line) == pkg) {
                return;
            }
        }
    }
    int fd = open_mod_file(api, "detected.txt", O_WRONLY | O_APPEND);
    if (fd >= 0) {
        std::string entry = pkg + "\n";
        write(fd, entry.data(), entry.size());
        close(fd);
    }
}

struct ModuleConfig {
    bool auto_detect = true;
    std::vector<std::string> targets;
};

static ModuleConfig load_config(zygisk::Api *api) {
    ModuleConfig cfg;

    std::string cfg_raw = read_file_from_mod(api, "config.prop");
    if (!cfg_raw.empty()) {
        std::istringstream iss(cfg_raw);
        std::string line;
        while (std::getline(iss, line)) {
            std::string t = trim_str(line);
            if (t == "auto_detect=0") {
                cfg.auto_detect = false;
            } else if (t == "auto_detect=1") {
                cfg.auto_detect = true;
            }
        }
    }

    bool targets_opened = false;
    std::string targets_raw = read_file_from_mod(api, "targets.txt", &targets_opened);
    if (!targets_opened) {
        LOGE("Warning: failed to open targets.txt (errno=%d: %s)", errno, strerror(errno));
    }
    if (!targets_raw.empty()) {
        std::istringstream iss(targets_raw);
        std::string line;
        while (std::getline(iss, line)) {
            std::string t = trim_str(line);
            if (!t.empty() && t[0] != '#') {
                cfg.targets.push_back(t);
            }
        }
    }

    return cfg;
}

static bool is_blacklisted_package(const std::string &pkg) {
    static const char *kBlacklist[] = {
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.phone",
        "com.android.providers.settings",
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.android.vending",
        "com.google.android.webview",
        "com.android.webview",
        "com.topjohnwu.magisk",
        "io.github.vvb2060.magisk",
        "org.lsposed.manager",
        "io.github.a13e300.ksuwebui",
        "com.dergoogler.mmrl"
    };
    for (const char *b : kBlacklist) {
        if (pkg == b) return true;
    }
    return false;
}

static bool buffer_has_packer_signature(const uint8_t *buf, size_t len) {
    static const char *kSignatures[] = {
        "libnpdcc",
        "libexec.so",
        "libexecmain.so",
        "libDexHelper.so",
        "libjiagu",
        "libsecmain.so"
    };
    for (const char *sig : kSignatures) {
        if (memmem(buf, len, sig, strlen(sig)) != nullptr) {
            return true;
        }
    }
    return false;
}

static bool file_tail_has_packer(const std::string &path) {
    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) return false;

    struct stat st {};
    if (fstat(fd, &st) < 0 || st.st_size <= 0) {
        close(fd);
        return false;
    }

    constexpr off_t kTailWindow = 1024 * 1024;
    off_t read_len = (st.st_size < kTailWindow) ? st.st_size : kTailWindow;
    off_t offset = st.st_size - read_len;

    if (lseek(fd, offset, SEEK_SET) < 0) {
        close(fd);
        return false;
    }

    std::vector<uint8_t> buf(static_cast<size_t>(read_len));
    ssize_t n = read(fd, buf.data(), buf.size());
    close(fd);
    if (n <= 0) return false;

    return buffer_has_packer_signature(buf.data(), static_cast<size_t>(n));
}

static bool dir_apks_have_packer(const std::string &app_dir) {
    DIR *d = opendir(app_dir.c_str());
    if (!d) return false;
    bool found = false;
    struct dirent *e;
    while ((e = readdir(d)) != nullptr) {
        size_t len = strlen(e->d_name);
        if (len > 4 && strcmp(e->d_name + len - 4, ".apk") == 0) {
            if (file_tail_has_packer(app_dir + "/" + e->d_name)) {
                found = true;
                break;
            }
        }
    }
    closedir(d);
    return found;
}

static bool is_auto_detected_protected_app(const std::string &pkg) {
    DIR *dir = opendir("/data/app");
    if (!dir) return false;

    std::string prefix = pkg + "-";
    bool found = false;
    struct dirent *ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] == '.') continue;
        std::string entry_name(ent->d_name);

        if (entry_name.rfind("~~", 0) == 0) {
            std::string sub_path = std::string("/data/app/") + entry_name;
            DIR *sub_dir = opendir(sub_path.c_str());
            if (!sub_dir) continue;
            struct dirent *sub_ent;
            while ((sub_ent = readdir(sub_dir)) != nullptr) {
                if (strncmp(sub_ent->d_name, prefix.c_str(), prefix.size()) == 0) {
                    if (dir_apks_have_packer(sub_path + "/" + sub_ent->d_name)) {
                        found = true;
                    }
                    break;
                }
            }
            closedir(sub_dir);
            if (found) break;
        } else if (strncmp(ent->d_name, prefix.c_str(), prefix.size()) == 0) {
            if (dir_apks_have_packer(std::string("/data/app/") + entry_name)) {
                found = true;
            }
            break;
        }
    }
    closedir(dir);
    return found;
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

static size_t scan_elf_symtabs(const uint8_t *data, size_t size, uintptr_t min_vaddr, std::vector<SymMatch> &out) {
    size_t total_scanned = 0;
    if (size < sizeof(Elf64_Ehdr)) return 0;
    const auto *ehdr = reinterpret_cast<const Elf64_Ehdr *>(data);
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS64) return 0;
    if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0) return 0;
    if (ehdr->e_shoff + static_cast<uint64_t>(ehdr->e_shnum) * sizeof(Elf64_Shdr) > size) return 0;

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
            total_scanned += count;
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
    return total_scanned;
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

    auto crc32_gen = reinterpret_cast<CrcGenerateTableFn>(dlsym(handle, "CrcGenerateTable"));
    auto crc64_gen = reinterpret_cast<Crc64GenerateTableFn>(dlsym(handle, "Crc64GenerateTable"));
    auto construct_fn = reinterpret_cast<XzUnpackerConstructFn>(dlsym(handle, "XzUnpacker_Construct"));
    auto init_fn = reinterpret_cast<XzUnpackerInitFn>(dlsym(handle, "XzUnpacker_Init"));
    auto code_fn = reinterpret_cast<XzUnpackerCodeFn>(dlsym(handle, "XzUnpacker_Code"));
    auto free_fn = reinterpret_cast<XzUnpackerFreeFn>(dlsym(handle, "XzUnpacker_Free"));

    if (!construct_fn || !init_fn || !code_fn || !free_fn) {
        LOGE("dlsym XzUnpacker functions failed");
        dlclose(handle);
        return false;
    }

    if (crc32_gen) crc32_gen();
    if (crc64_gen) crc64_gen();

    std::vector<uint8_t> unpacker_state(65536, 0);
    construct_fn(unpacker_state.data(), &kStdAlloc);
    init_fn(unpacker_state.data());

    decompressed.resize(4 * 1024 * 1024);
    size_t in_offset = 0;
    size_t out_offset = 0;
    bool ok = false;

    while (true) {
        if (out_offset == decompressed.size()) {
            if (decompressed.size() >= 64 * 1024 * 1024) {
                LOGE("Decompressed .gnu_debugdata exceeded 64 MB safety limit");
                break;
            }
            decompressed.resize(decompressed.size() * 2);
        }

        size_t in_chunk = comp_size - in_offset;
        size_t out_chunk = decompressed.size() - out_offset;
        int status = 0;

        int res = code_fn(
            unpacker_state.data(),
            decompressed.data() + out_offset,
            &out_chunk,
            comp_data + in_offset,
            &in_chunk,
            1,
            0,
            &status
        );

        in_offset += in_chunk;
        out_offset += out_chunk;

        if (res != 0) {
            LOGE("XzUnpacker_Code failed with res=%d status=%d", res, status);
            break;
        }

        if (status == 1 || (in_offset == comp_size && out_chunk == 0)) {
            decompressed.resize(out_offset);
            ok = (out_offset > 0);
            break;
        }
    }

    free_fn(unpacker_state.data());
    dlclose(handle);
    return ok;
}

static std::vector<SymMatch> find_ensure_modifiable_offsets(zygisk::Api *api, const char *elf_path) {
    std::vector<SymMatch> matches;

    struct stat st {};
    if (stat(elf_path, &st) < 0 || st.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr))) {
        LOGE("Failed to stat %s: %s", elf_path, strerror(errno));
        return matches;
    }

    std::ostringstream key_ss;
    key_ss << static_cast<unsigned long long>(st.st_ino) << ":"
           << static_cast<unsigned long long>(st.st_size) << ":"
           << static_cast<long long>(st.st_mtime);
    std::string expected_key = key_ss.str();

    std::string cache_raw = read_file_from_mod(api, "cache.txt");
    if (!cache_raw.empty()) {
        std::istringstream iss(cache_raw);
        std::string header;
        if (std::getline(iss, header) && trim_str(header) == expected_key) {
            std::string line;
            while (std::getline(iss, line)) {
                std::string t = trim_str(line);
                if (t.empty()) continue;
                size_t sp = t.find(' ');
                if (sp != std::string::npos) {
                    uintptr_t rel = static_cast<uintptr_t>(strtoull(t.substr(0, sp).c_str(), nullptr, 16));
                    std::string name = trim_str(t.substr(sp + 1));
                    if (rel != 0 && !name.empty()) {
                        matches.push_back({name, rel});
                    }
                }
            }
            if (!matches.empty()) {
                return matches;
            }
        }
    }

    int fd = open(elf_path, O_RDONLY);
    if (fd < 0) {
        LOGE("Failed to open %s: %s", elf_path, strerror(errno));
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

    scan_elf_symtabs(data, file_size, min_vaddr, matches);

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

    if (!matches.empty()) {
        int cfd = open_mod_file(api, "cache.txt", O_WRONLY | O_TRUNC);
        if (cfd >= 0) {
            std::ostringstream out_ss;
            out_ss << expected_key << "\n";
            for (const auto &m : matches) {
                out_ss << std::hex << m.rel_addr << " " << m.name << "\n";
            }
            std::string serialized = out_ss.str();
            write(cfd, serialized.data(), serialized.size());
            close(cfd);
        }
    }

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

    std::vector<uint8_t> backup(map_len);
    memcpy(backup.data(), reinterpret_cast<const void *>(page_start), map_len);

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
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        // 1. Never touch system UIDs (< 10000)
        if (!args->nice_name || args->uid < 10000) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        std::string full_proc;
        const char *proc = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (proc) {
            full_proc = proc;
            env_->ReleaseStringUTFChars(args->nice_name, proc);
        }
        if (full_proc.empty()) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        // Extract base package name (strip ':subprocess' suffix if present)
        size_t colon = full_proc.find(':');
        std::string base_pkg = (colon == std::string::npos) ? full_proc : full_proc.substr(0, colon);

        // 2. Never touch critical system, Google, or root packages
        if (is_blacklisted_package(base_pkg)) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        ModuleConfig cfg = load_config(api_);
        const char *match_reason = nullptr;
        bool was_auto_detected = false;

        for (const auto &t : cfg.targets) {
            if (t == base_pkg) {
                match_reason = "manual target";
                break;
            }
        }

        if (!match_reason && cfg.auto_detect) {
            if (is_auto_detected_protected_app(base_pkg)) {
                match_reason = "smart auto-detected";
                was_auto_detected = true;
            }
        }

        // 3. Unload immediately from all normal apps so nothing is affected
        if (!match_reason) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        if (was_auto_detected) {
            record_auto_detected_pkg(api_, base_pkg);
        }

        uintptr_t base = get_module_base(LIBART_PATH);
        if (base == 0) {
            LOGE("Could not find libart.so base for %s", full_proc.c_str());
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        auto offsets = find_ensure_modifiable_offsets(api_, LIBART_PATH);
        if (offsets.empty()) {
            LOGE("No EnsureModifiable symbols found for %s", full_proc.c_str());
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        int patched = 0;
        for (const auto &sym : offsets) {
            uintptr_t addr = base + sym.rel_addr;
            if (patch_return_true(addr)) {
                ++patched;
            }
        }
        if (patched > 0) {
            LOGI("Applied %d EnsureModifiable patch(es) to %s (%s)", patched, full_proc.c_str(), match_reason);
        }

        // 4. Unload module library after inline patch for Shamiko/NoHello stealth
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
};

REGISTER_ZYGISK_MODULE(ArtFinalPatchModule)
