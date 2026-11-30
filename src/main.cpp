// src/main.cpp — the knot command.
#include "knot/analysis.hpp"
#include "knot/stacks.hpp"
#include "knot/permission.hpp"
#include "knot/report.hpp"
#include "knot/symbols.hpp"
#include "knot/watch.hpp"

#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>

using namespace knot;

namespace {

void usage() {
    std::fputs(
        "knot - find out why a process is stuck\n\n"
        "  knot <pid> | --name NAME           diagnose (3 samples over 1 s)\n"
        "  knot --core FILE                   post-mortem on a core dump\n"
        "  knot watch <pid> | --name NAME     watchdog\n"
        "  knot show BUNDLE.knot.json         print a saved report\n\n"
        "ANALYSIS   --once  --samples N  --interval MS  --all-threads\n"
        "           --stacks  (Tier 2: call stacks; pauses each thread briefly, one at a time)\n"
        "OUTPUT     --json FILE (bundle)  -q (verdict line only)\n"
        "WATCH      --interval S  --stall S  --hot-lock N:S  --probe CMD  --on-hang CMD\n"
        "           --gcore  --out DIR  --cooldown S  --watch-once\n\n"
        "EXIT  0 healthy  1 deadlock  2 other finding  3 indeterminate  4 error\n",
        stderr);
}

pid_t pid_by_name(const std::string& name) {
    for (pid_t p : proc::list_numeric_dir("/proc"))
        if (auto c = proc::read_file(proc::path(p, "comm")); c && proc::trim(*c) == name) return p;
    return 0;
}

std::string arg_value(int& i, int argc, char** argv) {
    if (i + 1 >= argc) { usage(); std::exit(4); }
    return argv[++i];
}

// A non-negative integer that is the WHOLE string. (atoi read "12abc" as pid 12
// and "--samples x" as 0, silently.)
int number(const std::string& s) {
    int v = -1;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || end != s.data() + s.size() || v < 0) {
        std::fprintf(stderr, "knot: expected a non-negative number, got '%s'\n", s.c_str());
        std::exit(4);
    }
    return v;
}

int cmd_show(const std::string& file) {
    std::ifstream in(file);
    if (!in) { std::fprintf(stderr, "knot: cannot open %s\n", file.c_str()); return 4; }
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string j = ss.str();
    // The bundle carries its rendered text: find and unescape "report_text".
    const auto k = j.find("\"report_text\": \"");
    if (k == std::string::npos) { std::fputs("knot: not a knot bundle\n", stderr); return 4; }
    std::string out;
    for (std::size_t i = k + 16; i < j.size() && j[i] != '"'; ++i) {
        if (j[i] != '\\') { out += j[i]; continue; }
        const char e = j[++i];
        if (e == 'u' && i + 4 < j.size()) {   // json_escape writes other control characters as \u00XX
            out += static_cast<char>(std::strtol(j.substr(i + 1, 4).c_str(), nullptr, 16));
            i += 4;
            continue;
        }
        out += e == 'n' ? '\n' : e == 't' ? '\t' : e;
    }
    std::fputs(out.c_str(), stdout);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) { usage(); return 4; }
    std::string mode = "diagnose";
    pid_t pid = 0;
    std::string core_path, json_path;
    AnalyzeOptions ao;
    RenderOptions ro;
    WatchOptions wo;
    bool quiet = false;
    bool want_stacks = false;

    int i = 1;
    if (std::strcmp(argv[1], "watch") == 0) { mode = "watch"; i = 2; }
    else if (std::strcmp(argv[1], "show") == 0) { if (argc < 3) { usage(); return 4; } return cmd_show(argv[2]); }

    for (; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--once") ao.samples = 1;
        else if (a == "--samples") ao.samples = number(arg_value(i, argc, argv));
        else if (a == "--interval" && mode == "diagnose") ao.interval = std::chrono::milliseconds(number(arg_value(i, argc, argv)));
        else if (a == "--interval") wo.interval = std::chrono::seconds(number(arg_value(i, argc, argv)));
        else if (a == "--all-threads") ro.all_threads = true;
        else if (a == "--stacks") want_stacks = true;
        else if (a == "--json") json_path = arg_value(i, argc, argv);
        else if (a == "-q") quiet = true;
        else if (a == "--core") core_path = arg_value(i, argc, argv);
        else if (a == "--name") {
            const std::string n = arg_value(i, argc, argv);
            pid = pid_by_name(n);
            if (!pid) { std::fprintf(stderr, "knot: no process named %s\n", n.c_str()); return 4; }
        }
        else if (a == "--stall") wo.stall = std::chrono::seconds(number(arg_value(i, argc, argv)));
        else if (a == "--hot-lock") {   // N or N:S
            const std::string v = arg_value(i, argc, argv);
            const auto c = v.find(':');
            wo.hot_lock_waiters = number(v.substr(0, c));
            if (c != std::string::npos) wo.hot_lock_for = std::chrono::seconds(number(v.substr(c + 1)));
        }
        else if (a == "--probe") wo.probe = arg_value(i, argc, argv);
        else if (a == "--on-hang") wo.on_hang = arg_value(i, argc, argv);
        else if (a == "--gcore") wo.gcore = true;
        else if (a == "--out") wo.out_dir = arg_value(i, argc, argv);
        else if (a == "--cooldown") wo.cooldown = std::chrono::seconds(number(arg_value(i, argc, argv)));
        else if (a == "--watch-once") wo.once = true;
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else if (!a.empty() && a[0] != '-') pid = static_cast<pid_t>(number(a));
        else { std::fprintf(stderr, "knot: unknown option %s\n", a.c_str()); usage(); return 4; }
    }

    if (mode == "watch" && !core_path.empty()) {
        std::fputs("knot: watch needs a live process, not a core file\n", stderr);
        return 4;
    }

    try {
        std::unique_ptr<Source> src;
        if (!core_path.empty()) {
            src = std::make_unique<CoreFile>(core_path);
        } else {
            if (pid <= 0) { usage(); return 4; }
            const AccessReport access = check_access(pid);
            if (!access.can_read_syscalls) { std::fprintf(stderr, "knot: %s\n", access.explanation.c_str()); return 4; }
            src = std::make_unique<LiveProcess>(pid);
        }

        // Tier 2 is optional at BUILD time: without libdw, --stacks degrades to a note.
        std::unique_ptr<StackProvider> stacks;
        if (want_stacks) {
#ifdef KNOT_TIER2
            try {
                stacks = make_stack_provider(*src);
            } catch (const KnotError& e) {
                std::fprintf(stderr, "knot: stacks unavailable (%s); continuing without them\n", e.what());
            }
#else
            std::fprintf(stderr, "knot: built without libdw, so --stacks is unavailable "
                                 "(install elfutils-devel / libdw-dev and rebuild). Continuing without stacks.\n");
#endif
        }
        ao.stacks = stacks.get();
        wo.stacks = stacks.get();
        if (mode == "watch") return watch(pid, wo);

        SymbolResolver symbols(*src);
        const Report r = analyze(*src, ao, &symbols);
        if (quiet) std::printf("%s\n", r.verdict.summary.c_str());
        else render_text(r, std::cout, ro);
        if (!json_path.empty()) {
            std::ofstream f(json_path);
            render_json(r, f);
        }
        return r.verdict.exit_code;
    } catch (const KnotError& e) {
        std::fprintf(stderr, "knot: %s\n", e.what());
        return 4;
    }
}
