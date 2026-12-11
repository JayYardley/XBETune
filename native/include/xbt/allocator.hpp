#pragma once
#include "xbt/workspace.hpp"
#include <chrono>
#include <functional>

namespace xbt {
using AllocationRunner=std::function<Bytes(const Xbe&,Role,std::uint32_t,std::stop_token)>;
struct AllocationResult {Bytes image;WorkspaceReceipt receipt;};
void preflight_allocator(const Xbe&,Role,std::uint32_t);
// Runner receives only immutable bytes; real Windows runner writes a disposable copy.
AllocationResult allocate_workspace(const Xbe&,std::span<const Component>,
    const AllocationRunner&,std::uint32_t capacity=32768,std::stop_token stop={});
AllocationRunner windows_allocator(const std::filesystem::path& trusted_helper,
    std::chrono::milliseconds timeout=std::chrono::seconds(60));
// Serialize original header + canonical component plan; no trusted addresses.
// Loading reconstructs the original and independently qualifies the candidate.
Bytes encode_workspace_receipt(const WorkspaceReceipt&);
WorkspaceReceipt decode_workspace_receipt(const Xbe& candidate,View receipt);
// New directory only; writes both files, checks readback, never overwrites input.
// Source is re-read after allocation, before export.
WorkspaceReceipt export_workspace(const std::filesystem::path& source,
    const std::filesystem::path& new_directory,std::span<const Component>,
    const AllocationRunner&,std::uint32_t capacity=32768,std::stop_token stop={});
}
