#pragma once
#include "xbt/core.hpp"
#include <stop_token>
namespace xbt {
enum class Flow:std::uint8_t{normal,call,conditional,jump,ret,terminal};
enum class RefKind:std::uint8_t{call,branch,absolute_memory,address_literal,kernel_slot};
enum class IssueKind:std::uint8_t{unmapped_target,decode_failure,overlapping_decode,unresolved_transfer};
struct Instruction{
    std::uint32_t va{},id{};
    std::uint8_t size{};
    Flow flow{};
    std::optional<std::uint32_t> target;
    std::uint8_t imm_offset{},imm_size{},disp_offset{},disp_size{};
    bool operator==(const Instruction&)const=default;
};
struct Reference{std::uint32_t from{},to{};RefKind kind{};bool operator==(const Reference&)const=default;};
struct Issue{std::uint32_t va{};IssueKind kind{};bool operator==(const Issue&)const=default;};
struct FunctionLead{
    std::uint32_t entry{};
    std::size_t reachable_instructions{};
    bool partial{};
    bool operator==(const FunctionLead&)const=default;
};
struct Limits{
    std::size_t instructions=1000000, references=2000000, roots=65536,
        work_items=2000000, issues=65536, function_visits=4000000;
};
struct Analysis{
    Sha256 source{};
    std::vector<Instruction> instructions;
    std::vector<Reference> references;
    std::vector<FunctionLead> functions;
    std::vector<Issue> issues;
    bool cancelled=false,budget_exhausted=false,ambiguous=false;
    std::size_t decoded_bytes{};
    const Instruction* instruction(std::uint32_t va)const noexcept;
    const Instruction* containing(std::uint32_t va)const noexcept;
    // Strict boundary coverage, not permission to patch.
    bool covers(std::uint32_t va,std::size_t length)const noexcept;
    // references sorted by target, then source and kind.
    std::span<const Reference> incoming(std::uint32_t target)const noexcept;
};
// Entry-rooted recursive decoding plus explicitly supplied executable seeds.
// No linear sweep of arbitrary bytes; no claim of complete function discovery.
Analysis analyze(const Xbe&,const Limits& limits={},std::stop_token stop={},
                 std::span<const std::uint32_t> additional_seeds={});
std::string analysis_json(const Analysis&);
}
