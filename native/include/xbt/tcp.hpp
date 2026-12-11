#pragma once
#include "xbt/core.hpp"
#include <chrono>
#include <memory>
#include <stop_token>
#include <string_view>
namespace xbt {
using Deadline=std::chrono::steady_clock::time_point;
class TcpChannel {
public:
    virtual ~TcpChannel()=default;
    virtual std::size_t read(std::span<std::uint8_t>,Deadline,std::stop_token)=0;
    virtual void send(View,Deadline,std::stop_token)=0;
};
bool local_ipv4(std::string_view host) noexcept;
std::unique_ptr<TcpChannel> connect_local_tcp(std::string_view host,std::uint16_t port,Deadline,std::stop_token={});
}
