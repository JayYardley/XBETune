#include "xbt/payload.hpp"
#include <charconv>
#include <fstream>
#include <iostream>
namespace {
using namespace xbt;
std::uint32_t address(std::string_view s){
    std::uint32_t v{};auto [p,e]=std::from_chars(s.data(),s.data()+s.size(),v,16);
    if(e!=std::errc{}||p!=s.data()+s.size())throw Error("Invalid hex link base");return v;
}
int run(int argc,char** argv){
    if(argc==7&&std::string_view(argv[1])=="pack"){
        auto p=import_payload(load(argv[3]),load(argv[4]),argv[2],payload_source_hash(load(argv[5])));
        auto bytes=encode_payload(p);
        if(std::filesystem::exists(argv[6]))throw Error("Payload output already exists");
        std::ofstream f(argv[6],std::ios::binary);f.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));
        f.close();if(!f||load(argv[6])!=bytes)throw Error("Payload write failed");
        std::cout<<p.entry_name<<" "<<p.code.size()<<" bytes "<<p.absolute_offsets.size()<<" absolute relocations\n";return 0;
    }
    if(argc==6&&std::string_view(argv[1])=="compare"){
        auto p=decode_payload(load(argv[2]));auto base=address(argv[3]);
        auto independent=import_payload(load(argv[4]),load(argv[5]),p.entry_name,p.source,base);
        auto rebased=relocate_payload(p,base);
        if(rebased.code!=independent.code||rebased.entry!=base+independent.entry_offset||
           p.absolute_offsets!=independent.absolute_offsets)throw Error("Independent linker output differs");
        return 0;
    }
    std::cerr<<"pack <entry> <elf> <flat> <source> <output> or compare <record> <hex-base> <elf> <flat>\n";return 2;
}
}
int main(int argc,char** argv){try{return run(argc,argv);}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
