// src/symbols.cpp
#include "knot/symbols.hpp"

#include <cxxabi.h>
#include <elf.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <sstream>

namespace knot {

std::string demangle(const std::string& mangled) {
    int status = 0;
    char* d = abi::__cxa_demangle(mangled.c_str(), nullptr, nullptr, &status);
    if (status != 0 || !d) return mangled;   // plain C name, or not mangled
    std::string out(d);
    std::free(d);
    return out;
}

std::unique_ptr<ElfObject> ElfObject::load(const std::string& file_path) {
    const int fd = ::open(file_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return nullptr;
    struct stat st{};
    if (::fstat(fd, &st) < 0 || st.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr))) { ::close(fd); return nullptr; }
    const std::size_t size = static_cast<std::size_t>(st.st_size);
    void* map = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    ::close(fd);
    if (map == MAP_FAILED) return nullptr;
    const auto* base = static_cast<const unsigned char*>(map);

    auto obj = std::make_unique<ElfObject>();
    const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(base);
    const auto in_file = [&](std::uint64_t off, std::uint64_t len) { return off <= size && len <= size - off; };
    if (std::memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        !in_file(eh->e_phoff, std::uint64_t{eh->e_phnum} * sizeof(Elf64_Phdr)) ||
        !in_file(eh->e_shoff, std::uint64_t{eh->e_shnum} * sizeof(Elf64_Shdr))) {
        ::munmap(map, size);
        return nullptr;
    }

    const auto* ph = reinterpret_cast<const Elf64_Phdr*>(base + eh->e_phoff);
    for (int i = 0; i < eh->e_phnum; ++i)
        if (ph[i].p_type == PT_LOAD) obj->loads_.push_back({ph[i].p_vaddr, ph[i].p_memsz, ph[i].p_offset, ph[i].p_filesz});

    // Prefer .symtab (all symbols, incl. static/anonymous-namespace ones);
    // fall back to .dynsym (exported only) on a stripped binary.
    const auto* sh = reinterpret_cast<const Elf64_Shdr*>(base + eh->e_shoff);
    const Elf64_Shdr* symtab = nullptr;
    for (int want : {SHT_SYMTAB, SHT_DYNSYM}) {
        for (int i = 0; i < eh->e_shnum && !symtab; ++i)
            if (sh[i].sh_type == static_cast<Elf64_Word>(want)) symtab = &sh[i];
        if (symtab) { obj->has_symtab_ = want == SHT_SYMTAB; break; }
    }
    if (symtab && symtab->sh_link < eh->e_shnum && in_file(symtab->sh_offset, symtab->sh_size)) {
        const Elf64_Shdr& strtab = sh[symtab->sh_link];
        const auto* syms = reinterpret_cast<const Elf64_Sym*>(base + symtab->sh_offset);
        const std::size_t n = symtab->sh_size / sizeof(Elf64_Sym);
        for (std::size_t i = 0; i < n; ++i) {
            if (ELF64_ST_TYPE(syms[i].st_info) != STT_OBJECT || syms[i].st_size == 0) continue;
            if (syms[i].st_name >= strtab.sh_size) continue;
            const char* nm = reinterpret_cast<const char*>(base + strtab.sh_offset + syms[i].st_name);
            obj->objects_.push_back({syms[i].st_value, syms[i].st_size, nm});
        }
    }
    ::munmap(map, size);
    std::sort(obj->objects_.begin(), obj->objects_.end(),
              [](const Sym& a, const Sym& b) { return a.value < b.value; });
    return obj;
}

const ElfObject::Sym* ElfObject::object_at(std::uint64_t vaddr) const {
    auto it = std::upper_bound(objects_.begin(), objects_.end(), vaddr,
                               [](std::uint64_t v, const Sym& s) { return v < s.value; });
    if (it == objects_.begin()) return nullptr;
    --it;
    return vaddr < it->value + it->size ? &*it : nullptr;
}

SymbolResolver::SymbolResolver(const Source& src) : root_(src.file_root()), maps_(src.mappings()) {}

const SymbolResolver::ObjectRange* SymbolResolver::object_for(std::uint64_t addr) {
    if (!built_) {
