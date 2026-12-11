#pragma once
#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>
namespace xbt {
using Bytes=std::vector<std::uint8_t>;
using View=std::span<const std::uint8_t>;
using Sha256=std::array<std::uint8_t,32>;
using Sha1=std::array<std::uint8_t,20>;
struct Error:std::runtime_error{using std::runtime_error::runtime_error;};
constexpr std::size_t max_file=512u*1024u*1024u, max_recipes=16384;
bool within(std::uint64_t start,std::uint64_t length,std::uint64_t limit) noexcept;
View slice(View,std::size_t,std::size_t);
std::uint32_t u32(View,std::size_t);
std::uint16_t u16(View,std::size_t);
Bytes load(const std::filesystem::path&);
Sha256 sha256(View);
Sha1 section_digest(View);
std::string hex(View);
std::string json_string(const std::string&);
struct Section {
    std::uint32_t flags{},va{},vsize{},raw{},rawsize{};
    std::size_t header{};
    std::string name;
    bool executable()const noexcept{return (flags&4)!=0;}
    bool preloaded()const noexcept{return (flags&2)!=0;}
};
struct Library {std::string name;std::uint16_t major{},minor{},build{},flags{};};
struct Certificate {std::uint32_t title_id{},region{};std::string title;};
struct Import {std::uint32_t slot{},ordinal{};};
class Xbe {
public:
    explicit Xbe(Bytes);
    static Xbe open(const std::filesystem::path&);
    View bytes()const noexcept{return data_;}
    const std::vector<Section>& sections()const noexcept{return sections_;}
    const Section* section(std::uint32_t)const noexcept;
    std::optional<std::size_t> offset(std::uint32_t,std::size_t length=1)const noexcept;
    std::optional<std::uint32_t> address(std::size_t,std::size_t length=1)const noexcept;
    std::optional<View> read(std::uint32_t,std::size_t)const noexcept;
    std::uint32_t base()const noexcept{return base_;}
    std::uint32_t headers()const noexcept{return headers_;}
    std::uint32_t image_size()const noexcept{return image_size_;}
    std::uint32_t entry()const noexcept{return entry_;}
    std::uint32_t thunk()const noexcept{return thunk_;}
    bool imports_resolved()const noexcept{return imports_resolved_;}
    const std::string& build_type()const noexcept{return build_;}
    const std::optional<Certificate>& certificate()const noexcept{return cert_;}
    const std::vector<Library>& libraries()const noexcept{return libs_;}
    const std::optional<Library>& kernel_library()const noexcept{return kernel_;}
    const std::optional<Library>& xapi_library()const noexcept{return xapi_;}
    const std::vector<Import>& imports()const noexcept{return imports_;}
    const std::vector<std::string>& warnings()const noexcept{return warnings_;}
    const Sha256& hash()const noexcept{return hash_;}
private:
    Bytes data_;
    std::uint32_t base_{},headers_{},image_size_{},entry_{},thunk_{};
    bool imports_resolved_=false;
    Sha256 hash_{};
    std::vector<Section> sections_;
    std::vector<std::size_t> va_index_,raw_index_;
    std::string build_="unknown";
    std::optional<Certificate> cert_;
    std::vector<Library> libs_;
    std::optional<Library> kernel_,xapi_;
    std::vector<Import> imports_;
    std::vector<std::string> warnings_;
};
struct Recipe {
    std::string id;
    std::uint32_t va{};
    Bytes expected,replacement;
    std::string group;
    std::vector<std::string> dependencies,conflicts;
};
struct Change{std::size_t offset{};Bytes before,after;};
struct Transaction{Sha256 source{},candidate{};Bytes image;std::vector<Change> journal;};
// Deliberately in-memory data-only. No code/header writes or output file.
Transaction apply(const Xbe&,const Sha256&,std::span<const Recipe>);
Bytes restore(View,const Transaction&);
}
