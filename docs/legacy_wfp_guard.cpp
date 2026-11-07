#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <fwpmu.h>
#include <sddl.h>
#include <objbase.h>
#include <fstream>
#include <filesystem>
#include <sstream>
#include <vector>
#include <string>
#include <iostream>
#include <stdexcept>

static GUID guid(const wchar_t* s) { GUID g; if(FAILED(CLSIDFromString(s,&g))) throw std::runtime_error("guid"); return g; }
static GUID provider=guid(L"{B12DA178-E532-4E0C-94DF-1311818EE391}");
static GUID sublayer=guid(L"{6A0C567D-4978-44FB-9822-FCF67C79A1AB}");
static GUID v4=guid(L"{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}");
static GUID v6=guid(L"{4A72393B-319F-44BC-84C3-BA54DCB3B6B4}");
static GUID app=guid(L"{D78E1E87-8644-4EA5-9437-D809ECEFC971}");
static GUID pkg=guid(L"{71BC78FA-F17C-4997-A602-6ABB261F351C}");
static GUID addr=guid(L"{B235AE9A-1D64-49B8-A44C-5FF3D9095045}");
static GUID portkey=guid(L"{C35A604D-D22B-4E1A-91B4-68F674EE674B}");
static GUID protocol=guid(L"{3971EF2B-623E-4F9A-8CB1-6E79B806B9A7}");
static void check(DWORD e,const char* op) {if(e){std::ostringstream s;s<<op<<":0x"<<std::hex<<e;throw std::runtime_error(s.str());}}
static std::wstring wide(const std::string& s) {int n=MultiByteToWideChar(CP_UTF8,0,s.data(),(int)s.size(),NULL,0);std::wstring w(n,0);MultiByteToWideChar(CP_UTF8,0,s.data(),(int)s.size(),w.data(),n);return w;}
static std::vector<UINT64> ids(HANDLE engine) {
    // All filters installed by this helper belong to these two ALE layers.
    // Supply the actual layer as well as provider so WFP can restrict the query.
    std::vector<UINT64> result;
    const GUID* layers[]={&v4,&v6};
    for(const GUID* layer:layers){
        FWPM_FILTER_ENUM_TEMPLATE0 query={};query.providerKey=&provider;
        query.layerKey=*layer;query.enumType=FWP_FILTER_ENUM_FULLY_CONTAINED;
        query.actionMask=0xffffffffu;
        HANDLE eh=NULL;check(FwpmFilterCreateEnumHandle0(engine,&query,&eh),"enum handle");
        while(true){FWPM_FILTER0** entries=NULL;UINT32 n=0;DWORD e=FwpmFilterEnum0(engine,eh,256,&entries,&n);if(e){FwpmFilterDestroyEnumHandle0(engine,eh);check(e,"enum");}for(UINT32 i=0;i<n;i++)if(entries[i]->providerKey&&IsEqualGUID(*entries[i]->providerKey,provider))result.push_back(entries[i]->filterId);if(entries)FwpmFreeMemory0((void**)&entries);if(n<256)break;}
        FwpmFilterDestroyEnumHandle0(engine,eh);
    }
    return result;
}
static void add(HANDLE engine,const GUID& layer,const FWPM_FILTER_CONDITION0& identity,const FWPM_FILTER_CONDITION0* extra,const wchar_t* label) {
    FWPM_FILTER_CONDITION0 c[2]={identity,{}};if(extra)c[1]=*extra;
    FWPM_FILTER0 f={};CoCreateGuid(&f.filterKey);f.displayData.name=(wchar_t*)label;
    f.flags=0x1; f.providerKey=&provider;f.layerKey=layer;f.subLayerKey=sublayer;
    UINT64 weight=0xf000000000000000ULL;f.weight.type=FWP_UINT64;f.weight.uint64=&weight;
    f.numFilterConditions=extra?2:1;f.filterCondition=c;f.action.type=FWP_ACTION_BLOCK;
    UINT64 id=0;check(FwpmFilterAdd0(engine,&f,NULL,&id),"add filter");
}
static void addIdentity(HANDLE engine,const FWPM_FILTER_CONDITION0& identity,UINT16 port) {
    FWPM_FILTER_CONDITION0 c={};c.matchType=FWP_MATCH_NOT_EQUAL;
    c.fieldKey=addr;c.conditionValue.type=FWP_UINT32;c.conditionValue.uint32=0x7f000001;
    add(engine,v4,identity,&c,L"Claude guard: deny non-loopback IPv4");
    c.fieldKey=portkey;c.conditionValue.type=FWP_UINT16;c.conditionValue.uint16=port;
    add(engine,v4,identity,&c,L"Claude guard: deny other loopback ports");
    c.fieldKey=protocol;c.conditionValue.type=FWP_UINT8;c.conditionValue.uint8=IPPROTO_TCP;
    add(engine,v4,identity,&c,L"Claude guard: deny UDP and non-TCP");
    add(engine,v6,identity,NULL,L"Claude guard: deny IPv6");
}
int wmain(int argc,wchar_t** argv) {
    HANDLE engine=NULL;bool tx=false;
    try {
        if(argc<2)throw std::runtime_error("usage: wfp_guard status|remove|install manifest port");
        check(FwpmEngineOpen0(NULL,RPC_C_AUTHN_WINNT,NULL,NULL,&engine),"open engine");
        std::wstring command=argv[1];bool locked=(command==L"lock");
        if(locked||command==L"unlock"||command==L"status-lock"){
            provider=guid(L"{8D548CAE-CF42-4A55-8804-1C65EA62264E}");
            sublayer=guid(L"{4766F53B-8399-4706-856B-DA8C66C31525}");
            command=locked?L"install":command==L"status-lock"?L"status":L"remove";
        }
        if(command==L"status"){std::cout<<"{\"filters\":"<<ids(engine).size()<<"}\n";FwpmEngineClose0(engine);return 0;}
        check(FwpmTransactionBegin0(engine,0),"transaction");tx=true;
        for(auto id:ids(engine)){DWORD de=FwpmFilterDeleteById0(engine,id);if(de!=0&&de!=0x80320008)check(de,"delete owned filter");}
        if(command==L"remove") {
            DWORD se=FwpmSubLayerDeleteByKey0(engine,&sublayer);if(se!=0&&se!=0x80320002)check(se,"sublayer delete");
            DWORD pe=FwpmProviderDeleteByKey0(engine,&provider);if(pe!=0&&pe!=0x80320004)check(pe,"provider delete");
        } else if(command==L"install"&&argc==4) {
            FWPM_PROVIDER0 p={};p.providerKey=provider;p.flags=0x1;p.displayData.name=(wchar_t*)L"Claude scoped network guard";
            DWORD e=FwpmProviderAdd0(engine,&p,NULL);if(e!=0x80320009)check(e,"provider");
            FWPM_SUBLAYER0 sl={};sl.subLayerKey=sublayer;sl.flags=0x1;sl.providerKey=&provider;sl.displayData.name=(wchar_t*)L"Claude guard";sl.weight=0xE000;
            e=FwpmSubLayerAdd0(engine,&sl,NULL);if(e!=0x80320009)check(e,"sublayer");
            size_t consumed=0;int parsed=std::stoi(argv[3],&consumed);if(consumed!=wcslen(argv[3])||parsed<1||parsed>65535)throw std::runtime_error("invalid port");UINT16 port=(UINT16)parsed;
            std::filesystem::path manifestPath(argv[2]);
            std::error_code ec;auto fsize=std::filesystem::file_size(manifestPath,ec);
            if(ec||fsize<1||fsize>65536)throw std::runtime_error("manifest size");
            std::ifstream file;file.open(manifestPath);if(!file)throw std::runtime_error("manifest open");
            std::string line;unsigned scopes=0;
            while(std::getline(file,line)) {
                if(line.compare(0,3,"\xEF\xBB\xBF")==0)line.erase(0,3);
                if(!line.empty()&&line.back()=='\r')line.pop_back();if(line.empty()||line[0]=='#')continue;
                if(line.size()<3||line[1]!='\t')throw std::runtime_error("manifest format");
                if(++scopes>512)throw std::runtime_error("manifest scope limit");
                std::wstring value=wide(line.substr(2));FWPM_FILTER_CONDITION0 c={};c.matchType=FWP_MATCH_EQUAL;
                if(line[0]=='p') {
                    FWP_BYTE_BLOB* blob=NULL;check(FwpmGetAppIdFromFileName0(value.c_str(),&blob),"application identity");
                    c.fieldKey=app;c.conditionValue.type=FWP_BYTE_BLOB_TYPE;c.conditionValue.byteBlob=blob;
                    try {if(locked){add(engine,v4,c,NULL,L"Claude locked: deny all IPv4");add(engine,v6,c,NULL,L"Claude locked: deny all IPv6");}else addIdentity(engine,c,port);} catch(...){FwpmFreeMemory0((void**)&blob);throw;}FwpmFreeMemory0((void**)&blob);
                } else if(line[0]=='s') {
                    PSID sid=NULL;if(!ConvertStringSidToSidW(value.c_str(),&sid))throw std::runtime_error("SID parse");
                    c.fieldKey=pkg;c.conditionValue.type=FWP_SID;c.conditionValue.sid=(SID*)sid;
                    try {if(locked){add(engine,v4,c,NULL,L"Claude locked: deny all IPv4");add(engine,v6,c,NULL,L"Claude locked: deny all IPv6");}else addIdentity(engine,c,port);}catch(...){LocalFree(sid);throw;}LocalFree(sid);
                } else throw std::runtime_error("unknown scope");
            }
            if(!scopes)throw std::runtime_error("empty manifest refused");
        } else throw std::runtime_error("unknown command");
        check(FwpmTransactionCommit0(engine),"commit");tx=false;
        std::cout<<"{\"filters\":"<<ids(engine).size()<<",\"success\":true}\n";
        FwpmEngineClose0(engine);return 0;
    } catch(const std::exception& e) {if(engine){if(tx)FwpmTransactionAbort0(engine);FwpmEngineClose0(engine);}std::cerr<<e.what()<<"\n";return 1;}
}
