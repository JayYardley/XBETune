#pragma once
#include "xbt/core.hpp"
#include <stop_token>
namespace xbt {
enum class Role:std::uint8_t{code,data};
struct Component{std::string name;Role role;std::uint32_t bytes;};
struct Placement{Component part;std::uint32_t offset;};
struct WorkspacePlan{
    std::uint32_t capacity{},code_bytes{},data_bytes{};
    std::vector<Placement> components;
};
struct LocatedComponent{Placement placement;std::uint32_t va{},raw{};};
struct WorkspaceReceipt{
    Sha256 source{},candidate{};
    std::size_t original_size{},header_extent{};
    Bytes original_header;
    std::vector<LocatedComponent> components;
    std::uint32_t code_va{},data_va{},code_bytes{},data_bytes{};
};
// Compatible with the legacy shared_plan contract. Never allocates game RAM.
WorkspacePlan plan_workspace(std::span<const Component>,std::uint32_t capacity=32768);
// Validate a storage-only candidate produced by an external allocator.
// No process execution, patch authorization or guest boot claim.
WorkspaceReceipt qualify_workspace(const Xbe& original,const Xbe& candidate,
    const WorkspacePlan&,std::stop_token stop={});
Bytes restore_workspace(const Xbe& candidate,const WorkspaceReceipt& receipt);
// One-stage external RWX output -> independently qualified RX or RW section.
// The helper must have been run on a disposable copy, not the source.
Bytes normalize_allocator_output(const Xbe& before,const Xbe& raw_output,Role,
                                 std::uint32_t bytes,std::stop_token stop={});
}
