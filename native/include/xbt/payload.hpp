#pragma once
#include "xbt/allocator.hpp"
#include "xbt/patch.hpp"
#include <string_view>
namespace xbt {
constexpr std::uint32_t payload_base=0x40000,payload_alignment=256,payload_max_code=16384;
struct Payload{
    std::string entry_name;
    Sha256 source{},code_hash{};
    Bytes code;
    std::uint32_t entry_offset{};
    std::vector<std::uint32_t> absolute_offsets;
};
struct RelocatedPayload{Bytes code;std::uint32_t entry{};};
bool known_payload(std::string_view name) noexcept;
Sha256 payload_source_hash(View source);
// Build-time ELF32 reader. Only internal, statically linked i386 relocations.
// Runtime needs neither ELF tooling nor a compiler.
Payload import_payload(View elf,View flat,std::string_view name,const Sha256& source,
                       std::uint32_t base=payload_base);
Bytes encode_payload(const Payload&);
Payload decode_payload(View);
// Accept canonical base records only; exact internal absolute words rebased.
RelocatedPayload relocate_payload(const Payload&,std::uint32_t base);
struct PayloadRequest{
    std::string component;
    Bytes record;
    Sha256 expected_record_hash;
};
struct PayloadStage{
    Transaction transaction;
    std::vector<std::pair<std::string,std::uint32_t>> entries;
};
// Storage staging only: independently requalify the empty workspace, match
// exact locally trusted record hashes and put payloads inside reserved RX
// components. No original section edits, entry point change, or active hook.
PayloadStage stage_payloads(const Xbe& workspace,View receipt,
    std::span<const PayloadRequest>,std::stop_token stop={});
}
