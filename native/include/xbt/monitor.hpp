#pragma once
#include "xbt/diagnostic.hpp"
#include <chrono>
#include <memory>
#include <string_view>
namespace xbt {
using Deadline=std::chrono::steady_clock::time_point;
// Transport owns one connection; read returns zero only on EOF.
// Public protocol methods construct all command strings internally.
class MonitorTransport{
public:
    virtual ~MonitorTransport()=default;
    virtual std::size_t read(std::span<std::uint8_t>,Deadline,std::stop_token)=0;
    virtual void send(View,Deadline,std::stop_token)=0;
};
bool local_ipv4(std::string_view host) noexcept;
std::string console_path(std::string_view path);
struct Region{std::uint32_t base{},size{},protect{};};
class Monitor{
public:
    explicit Monitor(std::unique_ptr<MonitorTransport>,std::chrono::milliseconds timeout=std::chrono::seconds(3),std::stop_token stop={});
    static Monitor connect(std::string_view host,std::uint16_t port=731,
        std::chrono::milliseconds timeout=std::chrono::seconds(3),std::stop_token stop={});
    std::string running_image();
    std::vector<Region> regions();
    Bytes memory(std::uint32_t va,std::size_t length,std::span<const Region>);
    Sha256 running_hash(std::string_view expected_path,std::size_t expected_size);
private:
    std::unique_ptr<MonitorTransport> io_;
    std::chrono::milliseconds timeout_;
    std::stop_token stop_;
    Bytes buffer_;
    std::size_t position_{};
    bool failed_=false;
    std::string line(Deadline);
    std::pair<unsigned,std::string> status(Deadline);
    Bytes exact(std::size_t,Deadline);
    void send(std::string_view,Deadline);
    std::vector<std::string> query(std::string_view);
};
struct CaptureProof{
    Sha256 source{},candidate{};
    std::uint32_t state_va{},state_bytes{},counter{};
    std::optional<MetricsSnapshot> metrics;
    bool coherent=false;
};
// Explicit reviewed request is rebuilt from receipts and trusted payload
// identity; never interpret an unverified manifest as a memory address.
struct LiveCodeCheck{std::uint32_t va{};Bytes expected;};
CaptureProof capture_diagnostic(Monitor&,const std::filesystem::path& directory,
    const DiagnosticRequest&,std::string_view expected_console_path,
    const Limits& limits={},std::stop_token stop={},std::span<const LiveCodeCheck> extra={});
std::string capture_json(const CaptureProof&);
}
