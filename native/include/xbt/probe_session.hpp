#pragma once
#include "xbt/combined_probes.hpp"
#include "xbt/probe_ftp.hpp"
namespace xbt {
// Local, trusted workspace. OS random IDs are correlation tokens, not
// an authenticated identity. A failed entropy request is fatal.
Sha256 new_probe_run_id();
struct ProbeSession {
    std::filesystem::path directory;
    PreparedProbeRun prepared;
};
// Never reuse a session directory. Only complete sealed preparations
// can be reopened. Caller retains the original review and base inputs.
ProbeSession create_probe_session(const std::filesystem::path& session_root,
    const std::filesystem::path& package,const CombinedProbeRequest&,
    const Xbe& original,View base_ini,View hardware,const Limits& limits={},std::stop_token stop={});
ProbeSession verify_probe_session(const std::filesystem::path& session_root,
    const std::filesystem::path& package,const CombinedProbeRequest&,
    const Xbe& original,View base_ini,View hardware,const Sha256& run,
    const Limits& limits={},std::stop_token stop={});
// Fetch exactly the expected file from a caller-accessible E root.
// Save a private local copy and pointer-free JSON, sealed after readback.
// Repeated import of identical evidence is idempotent, different bytes
// for an already collected run are rejected. No remote modifications.
ProbeReport collect_probe_session(const std::filesystem::path& session_root,
    const std::filesystem::path& partition_root,const std::filesystem::path& package,
    const CombinedProbeRequest&,const Xbe& original,View base_ini,View hardware,
    const Sha256& run,const Limits& limits={},std::stop_token stop={});
// FTP intake uses the same sealed session archive; no console writes.
ProbeReport collect_probe_session_ftp(const std::filesystem::path& session_root,
    const ProbeFtpEndpoint&,const std::filesystem::path& package,
    const CombinedProbeRequest&,const Xbe& original,View base_ini,View hardware,
    const Sha256& run,const Limits& limits={},std::stop_token stop={},const FtpConnect& connector={});
// Stage a verified session without replacing the live game. Saves the
// current remote executable and staging receipt in a new local directory.
ProbeFtpStage stage_probe_session_ftp(const std::filesystem::path& session_root,
    const ProbeFtpEndpoint&,std::string_view game_root,const std::filesystem::path& package,
    const CombinedProbeRequest&,const Xbe& original,View base_ini,View hardware,
    const Sha256& run,const Limits& limits={},std::stop_token stop={},const FtpConnect& connector={});
ProbeReport verify_collected_probe_session(const std::filesystem::path& session_root,
    const std::filesystem::path& package,const CombinedProbeRequest&,
    const Xbe& original,View base_ini,View hardware,const Sha256& run,
    const Limits& limits={},std::stop_token stop={});
// Reconstruct sealed staging evidence before activation. Expected prior
// INI must be supplied independently (nullopt means qualified absence).
ProbeActivationResult activate_probe_session_ftp(const std::filesystem::path& session_root,
    const ProbeFtpEndpoint&,std::string_view game_root,const std::filesystem::path& package,
    const CombinedProbeRequest&,const Xbe& original,View base_ini,View hardware,const Sha256& run,
    std::optional<View> previous_ini,const ProbeActivationReview&,const Limits& limits={},
    std::stop_token stop={},const FtpConnect& connector={});
// Reopen exact activation intent and restore previous known state.
// Can be repeated after a lost reply; never overwrites a live file.
void restore_probe_session_ftp(const std::filesystem::path& session_root,
    const ProbeFtpEndpoint&,std::string_view game_root,const std::filesystem::path& package,
    const CombinedProbeRequest&,const Xbe& original,View base_ini,View hardware,const Sha256& run,
    std::optional<View> previous_ini,const ProbeActivationReview&,const Limits& limits={},
    std::stop_token stop={},const FtpConnect& connector={});
}
