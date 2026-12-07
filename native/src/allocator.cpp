#include "xbt/allocator.hpp"
#include <algorithm>
#include <fstream>
#include <random>
#include <system_error>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

namespace xbt {
namespace {
namespace fs=std::filesystem;
void check_stop(std::stop_token s){if(s.stop_requested())throw Error("Workspace allocation cancelled");}
void write_file(const fs::path& path,View bytes){
    std::ofstream out(path,std::ios::binary|std::ios::trunc);
    if(!out||!out.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size())))
        throw Error("Cannot write workspace file");
    out.close();if(!out)throw Error("Cannot close workspace file");
}
struct Directory{
    fs::path path;
    bool keep=false;
    explicit Directory(fs::path p):path(std::move(p)){
        if(!fs::create_directory(path))throw Error("Choose a new workspace output directory");
    }
    ~Directory(){if(!keep){std::error_code ec;fs::remove_all(path,ec);}}
    Directory(const Directory&)=delete;
};
#ifdef _WIN32
struct Scratch{
    fs::path path;
    Scratch(){
        auto parent=fs::temp_directory_path();std::random_device rng;
        for(int i=0;i<32;++i){
            auto p=parent/("xbetune-suite-"+std::to_string(rng())+"-"+std::to_string(rng()));
            if(fs::create_directory(p)){path=std::move(p);return;}
        }
        throw Error("Cannot create private allocator scratch directory");
    }
    ~Scratch(){std::error_code ec;fs::remove_all(path,ec);}
};
struct Handle{
    HANDLE h{};
    explicit Handle(HANDLE v=nullptr):h(v){}
    ~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
    Handle(const Handle&)=delete;
};
Bytes invoke(const fs::path& exe,const Xbe& x,Role role,std::uint32_t bytes,
             std::chrono::milliseconds timeout,std::stop_token stop){
    check_stop(stop);Scratch scratch;
    auto input=scratch.path/"input.xbe";write_file(input,x.bytes());
    // Relative ASCII input path deliberately avoids the upstream narrow argv
    // problem on Unicode Windows usernames/paths. No shell and no user-supplied
    // arguments beyond the explicit executable path and bounded role/size.
    std::wstring cmd=L"XboxImageXploder.exe input.xbe ";
    cmd+=role==Role::code?L".xbtcod ":L".xbtdat ";cmd+=std::to_wstring(bytes);
    Handle job(CreateJobObjectW(nullptr,nullptr));
    if(!job.h)throw Error("Cannot create allocator process job");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
    info.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if(!SetInformationJobObject(job.h,JobObjectExtendedLimitInformation,&info,sizeof(info)))
        throw Error("Cannot configure allocator job");
    STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
    if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,
         CREATE_SUSPENDED|CREATE_NO_WINDOW,nullptr,scratch.path.c_str(),&si,&pi))
        throw Error("Cannot launch trusted XboxImageXploder");
    Handle process(pi.hProcess),thread(pi.hThread);
    if(!AssignProcessToJobObject(job.h,process.h)){
        TerminateProcess(process.h,1);WaitForSingleObject(process.h,2000);
        throw Error("Cannot contain allocator process");
    }
    if(ResumeThread(thread.h)==DWORD(-1))throw Error("Cannot resume allocator process");
    const auto deadline=std::chrono::steady_clock::now()+timeout;
    for(;;){
        if(stop.stop_requested()||std::chrono::steady_clock::now()>=deadline){
            TerminateJobObject(job.h,1);WaitForSingleObject(process.h,2000);
            throw Error(stop.stop_requested()?"Workspace allocation cancelled":"XboxImageXploder timed out");
        }
        auto wait=WaitForSingleObject(process.h,25);
        if(wait==WAIT_OBJECT_0)break;
        if(wait!=WAIT_TIMEOUT)throw Error("Allocator wait failed");
    }
    DWORD code=1;
    if(!GetExitCodeProcess(process.h,&code)||code!=0)throw Error("XboxImageXploder failed");
    // Ensure descendants cannot keep modifying the candidate after the parent exits.
    TerminateJobObject(job.h,0);
    check_stop(stop);
    if(fs::is_symlink(input)||!fs::is_regular_file(input)||fs::file_size(input)!=x.bytes().size()+bytes)
        throw Error("XboxImageXploder did not produce exact append");
    auto result=load(input);
    if(result.size()!=x.bytes().size()+bytes)throw Error("Allocator output changed during read");
    return result;
}
#endif
}
AllocationRunner windows_allocator(const fs::path& helper,std::chrono::milliseconds timeout){
    if(timeout<=std::chrono::milliseconds::zero()||timeout>std::chrono::seconds(60))throw Error("Invalid allocator timeout");
#ifdef _WIN32
    auto exe=fs::canonical(helper);
    if(!fs::is_regular_file(exe)||fs::file_size(exe)>32u*1024u*1024u||
       _wcsicmp(exe.extension().c_str(),L".exe")!=0)throw Error("Choose a trusted local XboxImageXploder.exe");
    auto identity=sha256(load(exe));
    return [exe,identity,timeout](const Xbe& x,Role role,std::uint32_t bytes,std::stop_token stop){
        preflight_allocator(x,role,bytes);
        if(sha256(load(exe))!=identity)throw Error("Allocator executable changed");
        auto result=invoke(exe,x,role,bytes,timeout,stop);
        if(sha256(load(exe))!=identity)throw Error("Allocator executable changed during execution");
        return result;
    };
#else
    (void)helper;throw Error("XboxImageXploder native process integration is Windows-only");
#endif
}
AllocationResult allocate_workspace(const Xbe& x,std::span<const Component> parts,const AllocationRunner& runner,
                                    std::uint32_t capacity,std::stop_token stop){
    if(!runner)throw Error("Allocator runner unavailable");
    auto plan=plan_workspace(parts,capacity);check_stop(stop);
    for(auto& s:x.sections())if(s.name==".xbtcod"||s.name==".xbtdat")throw Error("Source already has workspace");
    preflight_allocator(x,Role::code,plan.code_bytes);
    Xbe raw_code(runner(x,Role::code,plan.code_bytes,stop));check_stop(stop);
    Xbe code(normalize_allocator_output(x,raw_code,Role::code,plan.code_bytes,stop));
    preflight_allocator(code,Role::data,plan.data_bytes);
    Xbe raw_data(runner(code,Role::data,plan.data_bytes,stop));check_stop(stop);
    auto image=normalize_allocator_output(code,raw_data,Role::data,plan.data_bytes,stop);
    Xbe candidate(image);
    auto receipt=qualify_workspace(x,candidate,plan,stop);check_stop(stop);
    return {std::move(image),std::move(receipt)};
}
WorkspaceReceipt export_workspace(const fs::path& source,const fs::path& output,
    std::span<const Component> parts,const AllocationRunner& runner,std::uint32_t capacity,std::stop_token stop){
    auto x=Xbe::open(source);
    if(fs::exists(output)||fs::is_symlink(output))throw Error("Choose a new workspace output directory");
    auto result=allocate_workspace(x,parts,runner,capacity,stop);
    check_stop(stop);
    if(sha256(load(source))!=x.hash())throw Error("Source changed during allocation");
    auto encoded=encode_workspace_receipt(result.receipt);
    Directory dir(output);
    auto candidate=dir.path/"storage-only.xbe",receipt=dir.path/"workspace.xbtw";
    write_file(candidate,result.image);write_file(receipt,encoded);
    auto y=Xbe::open(candidate);auto verified=decode_workspace_receipt(y,load(receipt));
    if(verified.source!=x.hash()||verified.candidate!=result.receipt.candidate)
        throw Error("Workspace export readback differs");
    check_stop(stop);
    if(sha256(load(source))!=x.hash())throw Error("Source changed during export");
    dir.keep=true;return verified;
}
}
