#pragma once
#include "xbt/device_recorder.hpp"
#include "xbt/monitor.hpp"
namespace xbt {
struct DeviceExport {
    Sha256 source{},candidate{},experiment{};
    std::size_t hook_count{};
    std::vector<std::uint32_t> mailbox_vas;
};
DeviceExport export_device_recorder(const std::filesystem::path& original,const std::filesystem::path& new_directory,
    const DeviceRecordRequest&,const AllocationRunner&,const Limits& limits={},std::stop_token stop={});
DeviceExport verify_device_recorder(const std::filesystem::path& directory,const DeviceRecordRequest&,
    const Limits& limits={},std::stop_token stop={});
enum class DeviceOutcome { unobserved,invalid,pending,raw_return,returned_success,reported_memory_failure,reported_invalid_request,other_failure };
// Interpretation requires independently reviewed HRESULT return ABI.
DeviceOutcome classify_device_result(const DeviceSnapshot&,bool hresult_reviewed);
const char* device_outcome_name(DeviceOutcome) noexcept;
struct DeviceObservation {
    std::uint32_t call_va{},target{};
    DeviceSnapshot snapshot;
};
struct DeviceCapture {
    DeviceExport identity;
    std::vector<DeviceObservation> observations;
};
DeviceCapture capture_device_recorder(Monitor&,const std::filesystem::path& directory,const DeviceRecordRequest&,
    std::string_view expected_console_path,const Limits& limits={},std::stop_token stop={});
std::string device_capture_json(const DeviceCapture&,bool hresult_reviewed=false);
}
