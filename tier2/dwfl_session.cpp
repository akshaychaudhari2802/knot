// tier2/dwfl_session.cpp — stacks for a live process or a core file, via elfutils libdwfl.
//
// libdwfl already does the hard parts (CFI unwinding, build-id and .gnu_debuglink
// lookup, DWARF line tables), for live processes AND cores, behind one API. v1 of
// the design hand-wrote ~1,500 lines of that; this file is the whole replacement.
#include "knot/stacks.hpp"
#include "knot/proc.hpp"
#include "knot/symbols.hpp"

#include "attach_safety.hpp"

#include <elfutils/libdwfl.h>

#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <utility>
#include <vector>

namespace knot {

namespace {

// libdwfl's find_elf callback has no user pointer that reaches the session, so the
// target pid is a process-wide value. Knot unwinds one target at a time.
std::atomic<pid_t> g_find_pid{0};

// Container-correct ELF lookup. /proc/<pid>/maps paths are in the TARGET's mount
// namespace: "/usr/lib64/libc.so.6" inside a container is not the host's libc.
// /proc/<pid>/root/<path> is the target's file, whatever namespace it lives in.
int find_elf_in_target_root(Dwfl_Module* mod, void** userdata, const char* modname, Dwarf_Addr base,
                            char** file_name, Elf** elfp) {
    const pid_t pid = g_find_pid.load(std::memory_order_relaxed);
    if (pid > 0 && modname && modname[0] == '/') {
        const std::string p = "/proc/" + std::to_string(pid) + "/root" + modname;
        const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            *file_name = ::strdup(p.c_str());   // libdwfl frees it
            return fd;                          // libdwfl takes the fd and does elf_begin itself
        }
    }
    // [vdso], deleted binaries (map_files fallback), everything else: stock behaviour.
    return dwfl_linux_proc_find_elf(mod, userdata, modname, base, file_name, elfp);
}

std::string dwfl_error() { return dwfl_errmsg(dwfl_errno()); }

class DwflSession final : public StackProvider {
public:
    static std::unique_ptr<DwflSession> live(pid_t pid) {
        static char* debuginfo_path = nullptr;   // nullptr = libdwfl's default search path
        static const Dwfl_Callbacks cbs = {find_elf_in_target_root, dwfl_standard_find_debuginfo, nullptr,
                                           &debuginfo_path};
        std::unique_ptr<DwflSession> s(new DwflSession);
        s->pid_ = pid;
        s->live_ = true;
        s->was_stopped_ = tier2::process_is_stopped(pid);
        g_find_pid.store(pid);
        s->dwfl_ = dwfl_begin(&cbs);
        if (!s->dwfl_) throw KnotError(ErrorKind::Internal, "dwfl_begin: " + dwfl_error());
        if (dwfl_linux_proc_report(s->dwfl_, pid) != 0)
            throw KnotError(ErrorKind::PermissionDenied, "dwfl_linux_proc_report: " + dwfl_error());
        if (dwfl_report_end(s->dwfl_, nullptr, nullptr) != 0)
            throw KnotError(ErrorKind::Internal, "dwfl_report_end: " + dwfl_error());
        // Nothing is stopped yet: libdwfl attaches lazily, per thread, inside
        // dwfl_getthread_frames(), and detaches before it returns.
        if (dwfl_linux_proc_attach(s->dwfl_, pid, false) != 0)
            throw KnotError(ErrorKind::PermissionDenied, "dwfl_linux_proc_attach: " + dwfl_error());
        tier2::install_detach_handlers();
        return s;
    }

    static std::unique_ptr<DwflSession> core(const std::string& core_path) {
        static char* debuginfo_path = nullptr;
        // Cores: modules come from the core's NT_FILE note; files are found by build-id.
        static const Dwfl_Callbacks cbs = {dwfl_build_id_find_elf, dwfl_standard_find_debuginfo, nullptr,
                                           &debuginfo_path};
        std::unique_ptr<DwflSession> s(new DwflSession);
        elf_version(EV_CURRENT);
        s->core_fd_ = ::open(core_path.c_str(), O_RDONLY | O_CLOEXEC);
        if (s->core_fd_ < 0) throw KnotError(ErrorKind::BadCore, "cannot open " + core_path);
        s->core_elf_ = elf_begin(s->core_fd_, ELF_C_READ_MMAP, nullptr);
        if (!s->core_elf_) throw KnotError(ErrorKind::BadCore, "elf_begin failed on " + core_path);
        s->dwfl_ = dwfl_begin(&cbs);
        if (!s->dwfl_) throw KnotError(ErrorKind::Internal, "dwfl_begin: " + dwfl_error());
        if (dwfl_core_file_report(s->dwfl_, s->core_elf_, nullptr) < 0)
            throw KnotError(ErrorKind::BadCore, "dwfl_core_file_report: " + dwfl_error());
        if (dwfl_report_end(s->dwfl_, nullptr, nullptr) != 0)
            throw KnotError(ErrorKind::Internal, "dwfl_report_end: " + dwfl_error());
        if (dwfl_core_file_attach(s->dwfl_, s->core_elf_) < 0)
            throw KnotError(ErrorKind::BadCore, "dwfl_core_file_attach: " + dwfl_error());
        return s;
    }

    ~DwflSession() override {
        if (dwfl_) dwfl_end(dwfl_);   // before elf_end: dwfl references the core Elf
        if (core_elf_) elf_end(core_elf_);
        if (core_fd_ >= 0) ::close(core_fd_);
        if (live_) g_find_pid.store(0);
    }

    std::optional<Stack> stack(pid_t tid, int max_frames) override {
        Ctx ctx{{}, max_frames};
        int rc;
        {
            // The thread is ptrace-stopped ONLY inside this block. Keep it minimal:
            // collect raw PCs here, symbolize after libdwfl has detached. (First
            // version symbolized inside the callback: 72.8 ms max pause, over the
            // 50 ms budget. DWARF line lookup does not need the thread stopped.)
            const auto t0 = std::chrono::steady_clock::now();
            tier2::AttachWindow window(pid_, live_ ? tid : 0, was_stopped_);   // Ctrl-C safe from here
            rc = dwfl_getthread_frames(dwfl_, tid, on_frame, &ctx);
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            if (live_ && ms > max_pause_ms_) max_pause_ms_ = ms;
        }
        // rc: 0 = walked to the outermost frame; DWARF_CB_ABORT = we stopped at max_frames;
        // -1 = the unwinder gave up. Frames gathered before giving up are still true.
        if (rc == -1) {
            err_ = dwfl_error();
            if (ctx.pcs.empty()) return std::nullopt;
        }
        Stack out;
        out.reserve(ctx.pcs.size());
        for (const auto& [pc, activation] : ctx.pcs)
            // A caller frame's PC is the RETURN address: it points at the instruction
            // after the call, which can belong to the next source line or even the
            // next function. Symbolize pc-1 for every frame except the innermost.
            out.push_back(symbolize(pc, activation ? pc : pc - 1));
        return out;
    }

    std::string last_error() const override { return err_; }
    double max_pause_ms() const override { return max_pause_ms_; }

private:
    struct Ctx {
        std::vector<std::pair<Dwarf_Addr, bool>> pcs;   // (pc, is_activation)
        int max;
    };

    DwflSession() = default;

    // Runs while the thread is stopped: no allocation beyond the vector, no lookups.
    static int on_frame(Dwfl_Frame* state, void* arg) {
        auto* c = static_cast<Ctx*>(arg);
        Dwarf_Addr pc = 0;
        bool activation = false;
        if (!dwfl_frame_pc(state, &pc, &activation)) return DWARF_CB_ABORT;
        c->pcs.emplace_back(pc, activation);
        return static_cast<int>(c->pcs.size()) >= c->max ? DWARF_CB_ABORT : DWARF_CB_OK;
    }

    Frame symbolize(Dwarf_Addr pc, Dwarf_Addr lookup) {
        // 64 idle workers share one stack: symbolize each PC once per session.
        if (auto it = cache_.find(pc); it != cache_.end()) return it->second;
        Frame f;
        f.pc = pc;
        if (Dwfl_Module* m = dwfl_addrmodule(dwfl_, lookup)) {
            const char* mainfile = nullptr;
            if (const char* name = dwfl_module_info(m, nullptr, nullptr, nullptr, nullptr, nullptr, &mainfile, nullptr)) {
                const std::string n = name;
                const auto slash = n.find_last_of('/');
                f.module = slash == std::string::npos ? n : n.substr(slash + 1);
            }
            if (const char* sym = dwfl_module_addrname(m, lookup)) f.function = demangle(sym);
            source_line(m, lookup, f);
        }
        cache_.emplace(pc, f);
        return f;
    }

    static void source_line(Dwfl_Module* m, Dwarf_Addr lookup, Frame& f) {
        int lineno = 0;
        if (Dwfl_Line* line = dwfl_module_getsrc(m, lookup)) {
            if (const char* file = dwfl_lineinfo(line, nullptr, &lineno, nullptr, nullptr, nullptr)) {
                f.file = file;
                f.line = lineno;
                return;
            }
        }
        // Fallback: dwfl_module_getsrc finds the compile unit through .debug_aranges,
        // which Clang does not emit by default (GCC does). Found in testing: the same
        // Clang-built victim had file:line with -gdwarf-aranges and none without.
        // Walk the CUs and ask each whether it covers the address.
        Dwarf_Addr bias = 0;
        for (Dwarf_Die* cu = dwfl_module_nextcu(m, nullptr, &bias); cu; cu = dwfl_module_nextcu(m, cu, &bias)) {
            if (dwarf_haspc(cu, lookup - bias) != 1) continue;
            if (Dwarf_Line* line = dwarf_getsrc_die(cu, lookup - bias)) {
                if (const char* file = dwarf_linesrc(line, nullptr, nullptr); file && dwarf_lineno(line, &lineno) == 0) {
                    f.file = file;
                    f.line = lineno;
                }
            }
            return;
        }
    }

    Dwfl* dwfl_ = nullptr;
    pid_t pid_ = 0;
    bool live_ = false;
    bool was_stopped_ = false;
    int core_fd_ = -1;
    Elf* core_elf_ = nullptr;
    std::string err_;
    double max_pause_ms_ = 0;
    std::unordered_map<Dwarf_Addr, Frame> cache_;
};

}  // namespace

std::unique_ptr<StackProvider> make_stack_provider(const Source& src) {
    if (src.is_live()) return DwflSession::live(src.pid());
    const auto* core = dynamic_cast<const CoreFile*>(&src);
    if (!core) throw KnotError(ErrorKind::NotSupported, "stacks need a live process or a core file");
    return DwflSession::core(core->path());
}

}  // namespace knot
