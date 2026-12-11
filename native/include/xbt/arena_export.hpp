#pragma once
#include "xbt/arena_highwater.hpp"
namespace xbt {
struct ArenaExport {
    Sha256 source{},candidate{},experiment{};
    std::uint32_t state_va{};
    std::size_t store_count{},unclassified_cursor_references{};
    std::uint32_t mailbox_va{};
};
ArenaExport export_arena_highwater(const std::filesystem::path& original,const std::filesystem::path& new_directory,
    const ArenaHighwaterRequest&,const AllocationRunner&,const Limits& limits={},std::stop_token stop={});
ArenaExport verify_arena_highwater(const std::filesystem::path& directory,const ArenaHighwaterRequest&,
    const Limits& limits={},std::stop_token stop={});
struct ArenaCapture {
    ArenaExport identity;
    ArenaPeak peak;
};
ArenaCapture capture_arena_highwater(Monitor&,const std::filesystem::path& directory,const ArenaHighwaterRequest&,
    std::string_view expected_console_path,const Limits& limits={},std::stop_token stop={});
std::string arena_capture_json(const ArenaCapture&);
struct ArenaRun {
    MemoryScope scope;
    Sha256 run_id{};
    MemoryPhase phase{};
    ArenaCapture first,last;
    bool locally_fresh=false,phase_complete=false;
};
struct ArenaQualification {
    bool ready=false;
    std::uint32_t observed_peak_bytes{};
    std::size_t matched_phases{};
    std::string reason;
};
// Research gate only, not CapacityEvidence. The experiment must reconstruct
// against the independently supplied review. Local run reports are not
// authenticated and decoded reference closure is not semantic closure.
ArenaQualification qualify_arena_runs(const std::filesystem::path& directory,const ArenaHighwaterRequest&,
    std::span<const ArenaRun>,std::span<const MemoryPhase> required,const Limits& limits={},std::stop_token stop={});
std::string arena_qualification_json(const ArenaQualification&);
}
