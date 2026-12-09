#pragma once
#include "xbt/tcp.hpp"
#include <functional>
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
}
