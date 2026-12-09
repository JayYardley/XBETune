#pragma once
#include "xbt/tcp.hpp"
#include <functional>
#include <optional>
namespace xbt {
// Plain FTP: explicit opt-in, trusted private network only. No discovery,
// default credentials, logging credentials, active mode or arbitrary commands.
struct ProbeFtpEndpoint {
    std::string host,username,password;
    std::uint16_t port=21;
    bool allow_plaintext=false;
    std::chrono::milliseconds timeout=std::chrono::seconds(15);
};
using FtpConnect=std::function<std::unique_ptr<TcpChannel>(std::string_view,std::uint16_t,Deadline,std::stop_token)>;
// One bounded passive binary download of the exact run file from /E/.
// Returns only after successful server completion and data EOF.
// Test connector is optional; production uses deadline-aware TCP.
Bytes ftp_probe_report(const ProbeFtpEndpoint&,const Sha256& run,
    std::stop_token stop={},const FtpConnect& connector={});
// Staging only: no replacement, deletion, rename, or launch of original
// files. Caller must own the game folder and trust standard exclusive MKD
// behavior on the selected FTP server. Keep game stopped during staging.
// Backup sink must persist the exact current XBE before any remote write.
struct ProbeFtpStage {
    std::string remote_directory;
    Sha256 previous_xbe{},candidate{},configuration{};
    bool already_candidate=false;
};
using ProbeBackupSink=std::function<void(View)>;
ProbeFtpStage ftp_stage_probe(const ProbeFtpEndpoint&,std::string_view game_root,
    std::string_view relative_xbe,std::string_view ini_name,const Sha256& run,
    View original,View candidate,View ini,const ProbeBackupSink&,
    std::stop_token stop={},const FtpConnect& connector={});
struct ProbeActivationReview {
    bool game_stopped=false,exclusive_no_overwrite_rename=false,missing_file_550=false;
};
struct ProbeActivationResult {
    bool xbe_changed=false,ini_changed=false;
};
// Explicit server qualification required; not a claim of atomic two-file
// replacement. Expected previous INI is absent or exact known bytes.
// Before any rename, persist the independent activation intent via sink.
using ProbeActivationSink=std::function<void()>;
ProbeActivationResult ftp_activate_probe(const ProbeFtpEndpoint&,std::string_view game_root,
    std::string_view relative_xbe,std::string_view ini_name,const Sha256& run,
    View previous_xbe,View candidate,std::optional<View> previous_ini,View ini,
    const ProbeActivationReview&,const ProbeActivationSink&,std::stop_token stop={},const FtpConnect& connector={});
// Explicit rollback after inspecting actual live and backup bytes. Never
// overwrite, delete, upload or retry a rename with an uncertain outcome.
void ftp_restore_probe(const ProbeFtpEndpoint&,std::string_view game_root,
    std::string_view relative_xbe,std::string_view ini_name,const Sha256& run,
    View previous_xbe,View candidate,std::optional<View> previous_ini,View ini,
    const ProbeActivationReview&,std::stop_token stop={},const FtpConnect& connector={});
}
