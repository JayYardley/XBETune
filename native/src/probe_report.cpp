#include "xbt/probe_report.hpp"
#include <algorithm>
#include <sstream>
#include <type_traits>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
bool nonzero(View b){return std::any_of(b.begin(),b.end(),[](auto v){return v!=0;});}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
std::uint32_t crc(View b){
    std::uint32_t c=0xffffffffu;for(auto v:b){c^=v;for(unsigned k=0;k<8;++k)c=(c>>1)^((0u-(c&1u))&0xedb88320u);}return ~c;
}
std::uint32_t state_bytes(ProbeKind k){
    switch(k){case ProbeKind::metrics:return metrics_state_bytes;case ProbeKind::ledger:return lifetime_recorder_bytes;
    case ProbeKind::arena:return arena_highwater_bytes;case ProbeKind::device:return device_record_bytes;case ProbeKind::surface:return surface_ledger_bytes;}
    throw Error("Unknown probe kind");
}
void validate(const ProbeContract& c){
    auto& s=c.scope;require(nonzero(s.source)&&nonzero(s.hardware_profile)&&nonzero(s.configuration)&&
        nonzero(c.candidate)&&nonzero(c.experiment)&&nonzero(c.run_id)&&!s.relative_xbe.empty()&&s.relative_xbe.size()<=1024&&
        s.relative_xbe.ends_with(".xbe"),"Invalid probe report contract");
    std::size_t start=0;
    while(start<s.relative_xbe.size()){
        auto end=s.relative_xbe.find('/',start);if(end==std::string::npos)end=s.relative_xbe.size();
        auto part=std::string_view(s.relative_xbe).substr(start,end-start);
        require(!part.empty()&&part!="."&&part!="..","Invalid relative probe path");
        for(unsigned char ch:part)require(ch>=32&&ch!=127&&ch!=':'&&ch!=92&&!(ch>='A'&&ch<='Z'),"Noncanonical probe path");
        start=end+1;
    }
    require(!c.probes.empty()&&c.probes.size()<=22,"Invalid probe count");
    std::array<unsigned,6> counts{};std::uint32_t pk=0,ps=0;
    for(auto p:c.probes){
        (void)state_bytes(p.kind);auto k=static_cast<std::uint32_t>(p.kind);
        require(++counts[k]<=((k<=2||k==5)?1u:k==3?4u:16u)&&((k<=2||k==5)?p.site==0:p.site!=0)&&
            (k>pk||(k==pk&&p.site>ps)),"Invalid or duplicate probe identity");
        require(k==3?(p.capacity&&p.capacity%4096==0&&p.capacity<=128u*1024u*1024u):p.capacity==0,"Invalid probe capacity");
        pk=k;ps=p.site;
    }
}
std::string metrics_json(const std::optional<MetricsSnapshot>& m,bool detailed){
    std::ostringstream o;o<<"{\"coherent\":"<<(m?"true":"false")<<",\"initialized\":"<<(m&&m->initialized?"true":"false")
        <<",\"memory_valid\":"<<(m&&m->memory_valid?"true":"false");
    if(m){
        o<<",\"entries\":"<<m->entries<<",\"updates\":"<<m->updates<<",\"samples\":"<<m->samples;
        if(m->memory_valid)o<<",\"total_pages\":"<<m->total_pages<<",\"free_pages\":"<<m->free_pages<<",\"minimum_free_pages\":"<<m->minimum_free_pages;
        if(m->initialized&&m->calls_per_second)o<<",\"calls_per_second\":"<<*m->calls_per_second;
        if(m->initialized&&m->interval_ms)o<<",\"interval_ms\":"<<*m->interval_ms;
    }
    if(detailed){
        o<<",\"memory_categories_pages\":";
        if(m&&m->memory_valid&&m->categories){
            auto& c=*m->categories;
            o<<"{\"committed\":"<<c.committed_pages<<",\"reserved\":"<<c.reserved_pages<<",\"cache\":"<<c.cache_pages
             <<",\"pool\":"<<c.pool_pages<<",\"stack\":"<<c.stack_pages<<",\"image\":"<<c.image_pages<<'}';
        }else o<<"null";
        o<<",\"interval_history_ms\":[";
        for(std::size_t i=0;i<24;++i){
            if(i)o<<',';
            if(m&&m->initialized&&m->interval_history_ms[i])o<<*m->interval_history_ms[i];else o<<"null";
        }
        o<<"],\"categories_additive\":false,\"minimum_is_sampled\":true";
    }
    o<<",\"presented_frames_verified\":false}";return o.str();
}
}
ProbeContract make_probe_contract(const Xbe& original,const Xbe& candidate,View ini,View hardware,std::string path,
        const Sha256& experiment,const Sha256& run,std::span<const ProbeSpec> probes){
    require(original.certificate()&&candidate.certificate()&&original.certificate()->title_id&&
        original.certificate()->title_id==candidate.certificate()->title_id,"Probe local title differs");
    require(!ini.empty()&&ini.size()<=256u*1024u&&!hardware.empty()&&hardware.size()<=65536&&probes.size()<=22,"Invalid probe local input bounds");
    ProbeContract c{{original.hash(),sha256(hardware),sha256(ini),std::move(path)},candidate.hash(),experiment,run,{probes.begin(),probes.end()}};
    validate(c);return c;
}
ProbeReport decode_probe_report(View b,const ProbeContract& c){
    validate(c);require(b.size()>=92&&b.size()<=16384,"Invalid probe report extent");
    const bool mailbox=eq(b.first(4),Bytes{'X','B','R','2'})&&u32(b,4)==2;
    require((mailbox||(eq(b.first(4),Bytes{'X','B','R','1'})&&u32(b,4)==1))&&u32(b,8)==b.size()&&u32(b,12)==c.probes.size()&&u32(b,16)&&!u32(b,20),"Invalid probe report header");
    require(eq(b.subspan(24,32),c.experiment)&&eq(b.subspan(56,32),c.run_id),"Probe experiment or run differs");
    require(crc(b.first(b.size()-4))==u32(b,b.size()-4),"Probe report CRC differs");
    ProbeReport r;r.intended=c;r.report_hash=sha256(b);r.sequence=u32(b,16);r.mailbox_report=mailbox;
    std::size_t at=88,body_end=b.size()-4;
    for(auto p:c.probes){
        require(mailbox||p.kind!=ProbeKind::surface,"Surface ledger requires XBR2 publication");
        auto n=state_bytes(p.kind);
        require(at<=body_end&&body_end-at>=(mailbox?24+n:16+2*n)&&u32(b,at)==static_cast<std::uint32_t>(p.kind)&&
            u32(b,at+4)==p.site&&u32(b,at+8)==n&&u32(b,at+12)==p.capacity,"Probe row differs from expected layout");
        auto acquisition=ProbeAcquisition::double_sample;std::uint32_t generation=0;
        if(mailbox){
            auto present=u32(b,at+16);generation=u32(b,at+20);
            require(present<=1&&bool(present)==bool(generation),"Invalid publication status");
            acquisition=present?ProbeAcquisition::publication:ProbeAcquisition::unavailable;
            at+=24;
        }else at+=16;
        auto first=b.subspan(at,n),second=mailbox?first:b.subspan(at+n,n);at+=mailbox?n:2*n;
        if(acquisition==ProbeAcquisition::unavailable){
            require(!nonzero(first),"Unavailable probe contains bytes");
            ProbeValue value;
            switch(p.kind){
            case ProbeKind::metrics:value=std::optional<MetricsSnapshot>{};break;
            case ProbeKind::ledger:value=LedgerSnapshot{};break;
            case ProbeKind::arena:value=ArenaPeak{};break;
            case ProbeKind::device:value=DeviceSnapshot{};break;
            case ProbeKind::surface:value=SurfaceLedgerSnapshot{};break;
            }
            r.observations.push_back({p,std::move(value),acquisition,0});continue;
        }
        switch(p.kind){
        case ProbeKind::metrics:r.observations.push_back({p,coherent_metrics(first,second)});break;
        case ProbeKind::ledger:r.observations.push_back({p,decode_lifetime_ledger(first,second)});break;
        case ProbeKind::arena:r.observations.push_back({p,decode_arena_peak(first,second,p.capacity)});break;
        case ProbeKind::device:r.observations.push_back({p,decode_device_record(first,second)});break;
        case ProbeKind::surface:r.observations.push_back({p,decode_surface_ledger(first,second)});break;
        }
        r.observations.back().acquisition=acquisition;r.observations.back().generation=generation;
    }
    require(at==body_end,"Unexpected trailing probe data");return r;
}
namespace {
std::string render_report(const ProbeReport& r,bool detailed){
    std::ostringstream o;o<<"{\"schema\":\""<<(detailed?"xbetune-native-probe-report-details-v1":"xbetune-native-probe-report-v1")<<"\",\"mailbox_report\":"<<(r.mailbox_report?"true":"false")<<",\"report_sha256\":\""<<hex(r.report_hash)
        <<"\",\"source_sha256\":\""<<hex(r.intended.scope.source)<<"\",\"intended_candidate_sha256\":\""<<hex(r.intended.candidate)
        <<"\",\"intended_configuration_sha256\":\""<<hex(r.intended.scope.configuration)<<"\",\"hardware_profile_sha256\":\""<<hex(r.intended.scope.hardware_profile)
        <<"\",\"experiment_sha256\":\""<<hex(r.intended.experiment)<<"\",\"run_id\":\""<<hex(r.intended.run_id)
        <<"\",\"relative_xbe\":"<<json_string(r.intended.scope.relative_xbe)<<",\"sequence\":"<<r.sequence
        <<",\"authenticated\":false,\"executable_identity_verified\":false,\"configuration_consumption_verified\":false"
        <<",\"run_freshness_verified\":false,\"phase_verified\":false,\"atomic_global_snapshot\":false,\"patch_authorized\":false,\"observations\":[";
    bool comma=false;for(auto& row:r.observations){
        if(comma)o<<',';
        comma=true;o<<"{\"kind\":"<<static_cast<std::uint32_t>(row.spec.kind)<<",\"site\":"<<row.spec.site<<",\"acquisition\":"<<json_string(row.acquisition==ProbeAcquisition::publication?"writer_publication":row.acquisition==ProbeAcquisition::unavailable?"not_published":"double_sample")<<",\"generation\":"<<row.generation<<",\"value\":";
        if(row.acquisition==ProbeAcquisition::unavailable){o<<"null}";continue;}
        std::visit([&](const auto& v){
            using T=std::decay_t<decltype(v)>;
            if constexpr(std::is_same_v<T,std::optional<MetricsSnapshot>>)o<<metrics_json(v,detailed);
            else if constexpr(std::is_same_v<T,LedgerSnapshot>)o<<ledger_json(v);
            else if constexpr(std::is_same_v<T,ArenaPeak>)o<<arena_peak_json(v);
            else if constexpr(std::is_same_v<T,DeviceSnapshot>)o<<device_record_json(v);
            else o<<(detailed?surface_ledger_details_json(v):surface_ledger_json(v));
        },row.value);
        o<<'}';
    }o<<"]}";return o.str();
}
}
std::string probe_report_json(const ProbeReport& r){return render_report(r,false);}
std::string probe_report_details_json(const ProbeReport& r){return render_report(r,true);}
}
