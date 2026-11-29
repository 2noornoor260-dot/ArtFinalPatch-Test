#include <android/log.h>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "zygisk.hpp"

#define LOG_TAG "ArtFinalPatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static constexpr const char *TARGET_CFG_PATH = "/data/local/tmp/art_patch_target.txt";
static constexpr const char *LIBART_PATH = "/apex/com.android.art/lib64/libart.so";

static std::string read_target_package() {
    FILE *fp = fopen(TARGET_CFG_PATH, "r");
    if (!fp) return "";
    char buf[256] = {0};
    if (!fgets(buf, sizeof(buf), fp)) {
        fclose(fp);
        return "";
    }
    fclose(fp);
    std::string pkg(buf);
    while (!pkg.empty() && std::isspace(static_cast<unsigned char>(pkg.back()))) {
        pkg.pop_back();
    }
    size_t start = 0;
    while (start < pkg.size() && std::isspace(static_cast<unsigned char>(pkg[start]))) {
        ++start;
    }
    return pkg.substr(start);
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

static uintptr_t find_symbol_addr(const char *elf_path, uintptr_t base_addr, const char *sym_name) {
    int fd = open(elf_path, O_RDONLY);
    if (fd < 0) return 0;

    struct stat st {};
    if (fstat(fd, &st) < 0 || st.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr))) {
        close(fd);
        return 0;
    }

    void *map = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return 0;

    auto *ehdr = reinterpret_cast<Elf64_Ehdr *>(map);
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        munmap(map, st.st_size);
        return 0;
    }

    uintptr_t min_vaddr = UINTPTR_MAX;
    auto *phdrs = reinterpret_cast<Elf64_Phdr *>(reinterpret_cast<uint8_t *>(map) + ehdr->e_phoff);
    for (int i = 0; i < ehdr->e_phnum; ++i) {
        if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_vaddr) {
            min_vaddr = phdrs[i].p_vaddr;
        }
    }
    if (min_vaddr == UINTPTR_MAX) min_vaddr = 0;
    uintptr_t load_bias = base_addr - min_vaddr;

    uintptr_t result = 0;
    auto *shdrs = reinterpret_cast<Elf64_Shdr *>(reinterpret_cast<uint8_t *>(map) + ehdr->e_shoff);
    for (int i = 0; i < ehdr->e_shnum; ++i) {
        if (shdrs[i].sh_type == SHT_SYMTAB || shdrs[i].sh_type == SHT_DYNSYM) {
            if (shdrs[i].sh_link >= ehdr->e_shnum) continue;
            auto *syms = reinterpret_cast<Elf64_Sym *>(reinterpret_cast<uint8_t *>(map) + shdrs[i].sh_offset);
            const char *strtab = reinterpret_cast<const char *>(map) + shdrs[shdrs[i].sh_link].sh_offset;
            size_t count = shdrs[i].sh_size / sizeof(Elf64_Sym);
            for (size_t j = 0; j < count; ++j) {
                if (syms[j].st_value != 0 && strcmp(strtab + syms[j].st_name, sym_name) == 0) {
                    result = load_bias + syms[j].st_value;
                    break;
                }
            }
            if (result != 0) break;
        }
    }

    munmap(map, st.st_size);
    return result;
}

static bool patch_return_true(uintptr_t addr) {
    if (addr == 0) return false;
    long page_size = sysconf(_SC_PAGESIZE);
    uintptr_t page_start = addr & ~(page_size - 1);
    uintptr_t page_end = (addr + 8 + page_size - 1) & ~(page_size - 1);
    size_t len = page_end - page_start;

    if (mprotect(reinterpret_cast<void *>(page_start), len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("mprotect RWX failed at 0x%lx", addr);
        return false;
    }

    // ARM64: mov w0, #1 (0x52800020) ; ret (0xd65f03c0)
    auto *code = reinterpret_cast<uint32_t *>(addr);
    code[0] = 0x52800020;
    code[1] = 0xd65f03c0;
    __builtin___clear_cache(reinterpret_cast<char *>(addr), reinterpret_cast<char *>(addr + 8));

    mprotect(reinterpret_cast<void *>(page_start), len, PROT_READ | PROT_EXEC);
    return true;
}

class ArtFinalPatchModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api_ = api;
        this->env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        std::string target = read_target_package();
        if (target.empty() || !args->nice_name) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        const char *proc = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (proc) {
            size_t tlen = target.size();
            if (target == proc || (strncmp(proc, target.c_str(), tlen) == 0 && proc[tlen] == ':')) {
                should_patch_ = true;
                matched_proc_ = proc;
            }
            env_->ReleaseStringUTFChars(args->nice_name, proc);
        }

        if (!should_patch_) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!should_patch_) return;

        uintptr_t base = get_module_base(LIBART_PATH);
        if (base == 0) {
            LOGE("Could not find libart.so base for %s", matched_proc_.c_str());
            return;
        }

        const char *symbols[] = {
            "_ZN3art3JNIILb0EE16EnsureModifiableEPNS_8ArtFieldE",
            "_ZN3art3JNIILb1EE16EnsureModifiableEPNS_8ArtFieldE"
        };

        int patched = 0;
        for (const char *sym : symbols) {
            uintptr_t addr = find_symbol_addr(LIBART_PATH, base, sym);
            if (addr != 0 && patch_return_true(addr)) {
                LOGI("Patched %s at 0x%lx in %s", sym, addr, matched_proc_.c_str());
                ++patched;
            }
        }

        if (patched == 0) {
            LOGE("EnsureModifiable symbol not found in %s", matched_proc_.c_str());
        }
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    bool should_patch_ = false;
    std::string matched_proc_;
};

REGISTER_ZYGISK_MODULE(ArtFinalPatchModule)
