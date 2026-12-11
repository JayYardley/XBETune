#pragma once
#include "xbt/companion.hpp"
#include <chrono>
#include <memory>
#include <stop_token>
namespace xbt {
// A local experiment contract. These hashes identify the intended local
// artifacts; XBC1 v1 does not transmit them or attest their consumption.
struct CompanionScope {
    Sha256 source{},candidate{},configuration{},hardware_profile{},run_id{};
    std::string relative_xbe;
    std::uint64_t session{};
    std::uint32_t title_id{};
    bool operator==(const CompanionScope&) const=default;
};
CompanionScope companion_scope(const Xbe& original,const Xbe& candidate,View ini,View hardware,
    std::string relative_xbe,std::uint64_t session,const Sha256& run_id);
enum class CompanionEnd : std::uint32_t { eof=1,limit=2,transport_error=3,invalid_packet=4,cancelled=5 };
struct ScopedCompanionReport {
    CompanionScope scope;
    CompanionEnd end=CompanionEnd::transport_error;
    std::uint32_t acknowledgements{};
    Bytes packets; // authenticated telemetry packets, never the key
};
using CompanionDeadline=std::chrono::steady_clock::time_point;
class CompanionChannel {
public:
    virtual ~CompanionChannel()=default;
    // Zero means EOF; transport must respect deadline and cancellation.
    virtual std::size_t read(std::span<std::uint8_t>,CompanionDeadline,std::stop_token)=0;
    virtual void send(View,CompanionDeadline,std::stop_token)=0;
};
// One owner, one connection, no retry. Accept valid packets before ACK;
// preserve authenticated prefix even on failure, never imply phase completion.
ScopedCompanionReport receive_companion(CompanionChannel&,const CompanionScope&,View key,std::stop_token stop={});
// Explicit loopback only, single accepted client, no auto discovery or LAN.
ScopedCompanionReport receive_companion_loopback(std::uint16_t port,const CompanionScope&,View key,
    std::chrono::seconds accept_timeout=std::chrono::seconds(30),std::stop_token stop={});
Bytes encode_companion_report(const ScopedCompanionReport&,View key);
ScopedCompanionReport decode_companion_report(View,const CompanionScope& expected,View key);
void export_companion_report(const std::filesystem::path& new_directory,const ScopedCompanionReport&,View key);
ScopedCompanionReport verify_companion_report(const std::filesystem::path&,const CompanionScope&,View key);
std::string scoped_companion_json(const ScopedCompanionReport&,View key);
}
