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
        built_ = true;
        // One range per file-backed object. Its load bias comes from its lowest
        // mapping: bias = start - (vaddr of the PT_LOAD containing that file offset).
        // Its runtime range spans ALL its PT_LOADs incl. memsz, which covers
        // .bss even where .bss lives in an ANONYMOUS mapping after the file.
        std::map<std::string, const Mapping*> lowest;
        for (const auto& m : maps_)
            if (!m.path.empty() && (!lowest.count(m.path) || m.start < lowest[m.path]->start)) lowest[m.path] = &m;
        for (const auto& [path, m] : lowest) {
            auto& slot = cache_[path];
            if (!slot) slot = ElfObject::load(root_ + path);
            if (!slot || slot->loads().empty()) continue;
            const ElfObject::Load* seg = nullptr;
            for (const auto& l : slot->loads())
                if ((l.offset & ~0xFFFull) <= m->offset && m->offset < l.offset + std::max<std::uint64_t>(l.filesz, 1)) { seg = &l; break; }
            if (!seg) seg = &slot->loads().front();
            ObjectRange r;
            r.path = path;
            r.elf = slot.get();
            r.bias = m->start - ((seg->vaddr & ~0xFFFull) + (m->offset - (seg->offset & ~0xFFFull)));
            r.lo = ~0ull;
            for (const auto& l : slot->loads()) {
                r.lo = std::min(r.lo, l.vaddr + r.bias);
                r.hi = std::max(r.hi, l.vaddr + l.memsz + r.bias);
            }
            ranges_.push_back(std::move(r));
        }
    }
    for (const auto& r : ranges_)
        if (addr >= r.lo && addr < r.hi) return &r;
    return nullptr;
}

std::optional<SymbolInfo> SymbolResolver::resolve(std::uint64_t addr) {
    const ObjectRange* r = object_for(addr);
    if (!r) return std::nullopt;
    const ElfObject::Sym* s = r->elf->object_at(addr - r->bias);
    if (!s) return std::nullopt;
    SymbolInfo info;
    info.full_name = demangle(s->name);
    info.name = info.full_name;
    const std::string anon = "(anonymous namespace)::";
    for (auto p = info.name.find(anon); p != std::string::npos; p = info.name.find(anon)) info.name.erase(p, anon.size());
    info.object = r->path.substr(r->path.rfind('/') + 1);
    info.offset = addr - r->bias - s->value;
    return info;
}

std::string SymbolResolver::location(std::uint64_t addr) {
    std::ostringstream os;
    if (const ObjectRange* r = object_for(addr)) {
        os << r->path.substr(r->path.rfind('/') + 1) << "+0x" << std::hex << (addr - r->bias);
        return os.str();
    }
    // Not in a loaded ELF object. Say what KIND of memory it is: a lock in a
    // MAP_SHARED mapping is a process-shared lock, and that is the clue a
    // reader needs ("heap/anon" there would hide it).
    for (const auto& m : maps_) {
        if (addr < m.start || addr >= m.end) continue;
        if (m.shared) {
            // MAP_SHARED|MAP_ANONYMOUS shows up as "/dev/zero (deleted)" in maps.
            const bool anon = m.path.empty() || m.path == "/dev/zero";
            os << "shared memory " << (anon ? "(anonymous)" : m.path) << " 0x" << std::hex << addr;
            return os.str();
        }
        break;
    }
    os << "heap/anon 0x" << std::hex << addr;
    return os.str();
}

}  // namespace knot
