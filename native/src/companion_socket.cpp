#include "xbt/companion_session.hpp"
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
using Clock=std::chrono::steady_clock;
#ifdef _WIN32
using Socket=SOCKET;
constexpr Socket invalid=INVALID_SOCKET;
int socket_error(){return WSAGetLastError();}
bool retry(int e){return e==WSAEWOULDBLOCK||e==WSAEINTR;}
void close_socket(Socket s){closesocket(s);}
struct Network{Network(){WSADATA d{};if(WSAStartup(MAKEWORD(2,2),&d))throw Error("Companion Winsock startup failed");}~Network(){WSACleanup();}};
bool nonblocking(Socket s){u_long one=1;return ioctlsocket(s,FIONBIO,&one)==0;}
#else
using Socket=int;
constexpr Socket invalid=-1;
int socket_error(){return errno;}
bool retry(int e){return e==EAGAIN||e==EWOULDBLOCK||e==EINTR;}
void close_socket(Socket s){::close(s);}
struct Network{};
bool nonblocking(Socket s){auto f=fcntl(s,F_GETFL,0);return f>=0&&fcntl(s,F_SETFL,f|O_NONBLOCK)==0;}
#endif
struct Handle {
    Socket fd;
    explicit Handle(Socket s):fd(s){if(fd==invalid)throw Error("Companion socket creation failed");}
    ~Handle(){close_socket(fd);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
};
void wait_socket(Socket fd,bool write,CompanionDeadline end,std::stop_token stop){
    for(;;){
        if(stop.stop_requested()||Clock::now()>=end)throw Error("Companion socket deadline or cancellation");
#ifdef _WIN32
        fd_set ready,errors;FD_ZERO(&ready);FD_ZERO(&errors);FD_SET(fd,&ready);FD_SET(fd,&errors);
        timeval delay{0,25000};auto r=select(0,write?nullptr:&ready,write?&ready:nullptr,&errors,&delay);
#else
        pollfd p{fd,static_cast<short>(write?POLLOUT:POLLIN),0};auto r=poll(&p,1,25);
#endif
        if(r>0)return;
        if(r<0&&!retry(socket_error()))throw Error("Companion socket wait failed");
    }
}
class Channel final:public CompanionChannel {
    Socket fd_;
public:
    explicit Channel(Socket fd):fd_(fd){}
    std::size_t read(std::span<std::uint8_t> b,CompanionDeadline end,std::stop_token stop) override{
        for(;;){
            wait_socket(fd_,false,end,stop);
            auto n=recv(fd_,reinterpret_cast<char*>(b.data()),static_cast<int>(b.size()),0);
            if(n>=0)return static_cast<std::size_t>(n);
            if(!retry(socket_error()))throw Error("Companion receive failed");
        }
    }
    void send(View b,CompanionDeadline end,std::stop_token stop) override{
        while(!b.empty()){
            wait_socket(fd_,true,end,stop);
#ifdef _WIN32
            constexpr int flags=0;
#else
            constexpr int flags=MSG_NOSIGNAL;
#endif
            auto n=::send(fd_,reinterpret_cast<const char*>(b.data()),static_cast<int>(b.size()),flags);
            if(n>0)b=b.subspan(static_cast<std::size_t>(n));
            else if(n==0||!retry(socket_error()))throw Error("Companion ACK send failed");
        }
    }
};
}
ScopedCompanionReport receive_companion_loopback(std::uint16_t port,const CompanionScope& scope,View key,
        std::chrono::seconds accept_timeout,std::stop_token stop){
    if(!port||accept_timeout<std::chrono::seconds(1)||accept_timeout>std::chrono::seconds(180)||stop.stop_requested())
        throw Error("Invalid Companion listener configuration");
    // Validate identity and key before opening the listener, without
    // sending or writing any report. No socket on arbitrary LAN address.
    (void)encode_companion_report(ScopedCompanionReport{scope,CompanionEnd::transport_error,0,{}},key);
    [[maybe_unused]] Network network;
    Handle server(::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP));
    sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);addr.sin_port=htons(port);
    if(bind(server.fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))||listen(server.fd,1)||!nonblocking(server.fd))
        throw Error("Companion loopback bind/listen failed");
    auto end=Clock::now()+accept_timeout;
    Socket peer=invalid;
    for(;;){
        wait_socket(server.fd,false,end,stop);peer=accept(server.fd,nullptr,nullptr);
        if(peer!=invalid)break;
        if(!retry(socket_error()))throw Error("Companion accept failed");
    }
    Handle client(peer);if(!nonblocking(client.fd))throw Error("Companion channel setup failed");
    Channel channel(client.fd);return receive_companion(channel,scope,key,stop);
}
}
