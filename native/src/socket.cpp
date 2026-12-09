#include "xbt/monitor.hpp"
#include <algorithm>
#include <cerrno>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#endif
namespace xbt {
namespace {
#ifdef _WIN32
using Socket=SOCKET;
constexpr Socket invalid=INVALID_SOCKET;
int error(){return WSAGetLastError();}
bool pending(int e){return e==WSAEWOULDBLOCK||e==WSAEINPROGRESS||e==WSAEALREADY;}
bool interrupted(int e){return e==WSAEINTR;}
void close_socket(Socket s){closesocket(s);}
struct Network{Network(){WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))throw Error("Winsock startup failed");}~Network(){WSACleanup();}};
#else
using Socket=int;
constexpr Socket invalid=-1;
int error(){return errno;}
bool pending(int e){return e==EAGAIN||e==EWOULDBLOCK||e==EINPROGRESS||e==EALREADY;}
bool interrupted(int e){return e==EINTR;}
void close_socket(Socket s){::close(s);}
struct Network{};
#endif
class Tcp final:public MonitorTransport{
    Network network_;
    Socket fd_=invalid;
    void wait(bool writing,Deadline end,std::stop_token stop){
        for(;;){
            if(stop.stop_requested()||std::chrono::steady_clock::now()>=end)throw Error("TCP cancelled or timed out");
#ifdef _WIN32
            fd_set set,err;FD_ZERO(&set);FD_ZERO(&err);FD_SET(fd_,&set);FD_SET(fd_,&err);
            timeval delay{0,25000};
            auto r=select(0,writing?nullptr:&set,writing?&set:nullptr,&err,&delay);
#else
            pollfd p{fd_,static_cast<short>(writing?POLLOUT:POLLIN),0};auto r=poll(&p,1,25);
#endif
            if(r>0)return;
            if(r<0&&!interrupted(error()))throw Error("TCP socket wait failed");
        }
    }
public:
    Tcp(std::string_view host,std::uint16_t port,Deadline end,std::stop_token stop){
        fd_=::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(fd_==invalid)throw Error("Cannot create TCP socket");
        try{
#ifdef _WIN32
            u_long nonblocking=1;if(ioctlsocket(fd_,FIONBIO,&nonblocking))throw Error("Cannot configure TCP socket");
#else
            auto flags=fcntl(fd_,F_GETFL,0);if(flags<0||fcntl(fd_,F_SETFL,flags|O_NONBLOCK)<0)throw Error("Cannot configure TCP socket");
#endif
            sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_port=htons(port);auto name=std::string(host);
            if(inet_pton(AF_INET,name.c_str(),&addr.sin_addr)!=1)throw Error("Invalid TCP address");
            if(stop.stop_requested())throw Error("TCP cancelled");
            if(::connect(fd_,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))!=0){
                if(!pending(error()))throw Error("TCP connection refused");
                wait(true,end,stop);int code=0;
#ifdef _WIN32
                int len=sizeof(code);
#else
                socklen_t len=sizeof(code);
#endif
                if(getsockopt(fd_,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&code),&len)||code)throw Error("TCP connection refused");
            }
        }catch(...){close_socket(fd_);fd_=invalid;throw;}
    }
    ~Tcp()override{if(fd_!=invalid)close_socket(fd_);}
    std::size_t read(std::span<std::uint8_t> b,Deadline end,std::stop_token stop)override{
        for(;;){
            wait(false,end,stop);
            auto n=recv(fd_,reinterpret_cast<char*>(b.data()),static_cast<int>(b.size()),0);
            if(n>=0)return static_cast<std::size_t>(n);
            auto e=error();if(!pending(e)&&!interrupted(e))throw Error("TCP read failed");
        }
    }
    void send(View b,Deadline end,std::stop_token stop)override{
        while(!b.empty()){
            wait(true,end,stop);
#ifdef _WIN32
            constexpr int flags=0;
#else
            constexpr int flags=MSG_NOSIGNAL;
#endif
            auto n=::send(fd_,reinterpret_cast<const char*>(b.data()),static_cast<int>(b.size()),flags);
            if(n>0)b=b.subspan(static_cast<std::size_t>(n));
            else if(n==0||(!pending(error())&&!interrupted(error())))throw Error("TCP write failed");
        }
    }
};
}
std::unique_ptr<TcpChannel> connect_local_tcp(std::string_view host,std::uint16_t port,Deadline end,std::stop_token stop){
    if(!local_ipv4(host)||!port||stop.stop_requested()||std::chrono::steady_clock::now()>=end)
        throw Error("Invalid local TCP endpoint or expired deadline");
    return std::make_unique<Tcp>(host,port,end,stop);
}
Monitor Monitor::connect(std::string_view host,std::uint16_t port,std::chrono::milliseconds timeout,std::stop_token stop){
    if(!local_ipv4(host)||!port||timeout<=std::chrono::milliseconds::zero()||timeout>std::chrono::seconds(10))
        throw Error("Use an explicit local IPv4 address and valid monitor port");
    return Monitor(connect_local_tcp(host,port,std::chrono::steady_clock::now()+timeout,stop),timeout,stop);
}
}
