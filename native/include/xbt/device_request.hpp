#pragma once
#include "xbt/graphics.hpp"
namespace xbt {
enum class ParameterBase { absolute,frame,stack };
struct DisplayField {
    std::uint32_t offset{},value{},writer_va{};
};
struct DeviceRequest {
    std::uint32_t call_va{},target{};
    std::string api;
    ParameterBase base{};
    std::int64_t location{};
    std::vector<DisplayField> fields;
    std::optional<DisplayCost> budget;
    bool complete_fields=false;
    std::vector<std::string> warnings;
};
struct DeviceResearch {
    Sha256 source{};
    std::vector<DeviceRequest> requests;
    std::size_t unresolved_calls{},unsupported_symbols{};
    bool incomplete=false,cancelled=false,truncated=false;
};
DeviceResearch discover_device_requests(const Xbe&,const SymbolScan&,const Limits& limits={},std::stop_token stop={});
std::string device_research_json(const DeviceResearch&);
struct DisplayAlternative {
    std::string name;
    std::uint32_t width{},height{},color_format{},depth_format{},backbuffers{},sample_mode{};
    std::uint64_t nominal_bytes{};
    std::int64_t delta_bytes{}; // alternative minus original
    std::vector<std::string> blockers;
};
// Conditional alternatives only; never a recipe or permission to resize.
std::vector<DisplayAlternative> display_alternatives(const DeviceRequest&);
}
