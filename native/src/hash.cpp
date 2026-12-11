#include "xbt/core.hpp"
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#else
#include <openssl/evp.h>
#include <memory>
#endif
namespace xbt {
namespace {
#ifdef _WIN32
template<std::size_t N> std::array<std::uint8_t,N> digest(const wchar_t* alg,View a,View b={}){
    struct Provider{BCRYPT_ALG_HANDLE h{};~Provider(){if(h) BCryptCloseAlgorithmProvider(h,0);}} provider;
    auto check=[](NTSTATUS s){if(s<0)throw Error("BCrypt digest failure");};
    check(BCryptOpenAlgorithmProvider(&provider.h,alg,nullptr,0));
    DWORD n=0,used=0;
    check(BCryptGetProperty(provider.h,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&n),sizeof(n),&used,0));
    Bytes storage(n);
    struct Hash{BCRYPT_HASH_HANDLE h{};~Hash(){if(h) BCryptDestroyHash(h);}} hash;
    check(BCryptCreateHash(provider.h,&hash.h,storage.data(),n,nullptr,0,0));
    for(View v:{a,b}){
        if(v.size()>UINT32_MAX)throw Error("Digest input exceeds limit");
        if(!v.empty())check(BCryptHashData(hash.h,const_cast<PUCHAR>(v.data()),static_cast<ULONG>(v.size()),0));
    }
    std::array<std::uint8_t,N> out{};
    check(BCryptFinishHash(hash.h,out.data(),static_cast<ULONG>(N),0));return out;
}
#else
template<std::size_t N> std::array<std::uint8_t,N> digest(const EVP_MD* alg,View a,View b={}){
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    std::array<std::uint8_t,N> out{};unsigned n=0;
    if(!ctx||EVP_DigestInit_ex(ctx.get(),alg,nullptr)!=1||
       (!a.empty()&&EVP_DigestUpdate(ctx.get(),a.data(),a.size())!=1)||
       (!b.empty()&&EVP_DigestUpdate(ctx.get(),b.data(),b.size())!=1)||
       EVP_DigestFinal_ex(ctx.get(),out.data(),&n)!=1||n!=N)throw Error("OpenSSL digest failure");
    return out;
}
#endif
}
Sha256 sha256(View b){
#ifdef _WIN32
    return digest<32>(BCRYPT_SHA256_ALGORITHM,b);
#else
    return digest<32>(EVP_sha256(),b);
#endif
}
Sha1 section_digest(View b){
    if(b.size()>UINT32_MAX)throw Error("Section exceeds size field");
    auto n=static_cast<std::uint32_t>(b.size());
    const std::array<std::uint8_t,4> length{static_cast<std::uint8_t>(n),static_cast<std::uint8_t>(n>>8),static_cast<std::uint8_t>(n>>16),static_cast<std::uint8_t>(n>>24)};
#ifdef _WIN32
    return digest<20>(BCRYPT_SHA1_ALGORITHM,length,b);
#else
    return digest<20>(EVP_sha1(),length,b);
#endif
}
std::string hex(View b){
    constexpr char h[]="0123456789abcdef";std::string s;s.reserve(b.size()*2);
    for(auto v:b){s+=h[v>>4];s+=h[v&15];}return s;
}
}
