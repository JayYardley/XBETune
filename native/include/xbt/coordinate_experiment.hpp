#pragma once
#include "xbt/memory_policy.hpp"
#include "xbt/patch.hpp"
#include "xbt/model/coordinate_plan.hpp"
namespace xbt {
struct CoordinateExperimentReview {
    MemoryScope scope;
    // Independently reviewed context, exact site/role and dependency closure.
    // The adapter does not discover semantic roles from immediate values.
    bool role_reviewed=false,consumer_closure_reviewed=false,mode_coverage_reviewed=false,
        conventions_reviewed=false,projection_input_reviewed=false;
    std::vector<model::CoordinateGroup> groups;
};
struct CoordinateExperiment {Transaction transaction;Sha256 plan{};model::CoordinatePlan coordinates;};
// Static reviewed experiment only. The exact nonempty INI (at most 256 KiB)
// and hardware declaration (at most 64 KiB) are bound into plan identity;
// they are not consumed by an injected runtime configuration reader.
CoordinateExperiment generate_coordinate_experiment(const Xbe&,const CoordinateExperimentReview&,
    View base_ini,View hardware,const Limits& limits={},std::stop_token stop={});
}
