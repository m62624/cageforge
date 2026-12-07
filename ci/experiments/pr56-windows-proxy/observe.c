#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <userenv.h>
#include <wchar.h>
#include "spec.h"

static unsigned short PORT;
static const wchar_t workdir[]=L"C:\\Program Files\\CageforgePeerHttpPR56";
static const wchar_t exe[]=L"C:\\Program Files\\CageforgePeerHttpPR56\\peer-http.exe";

typedef HRESULT (WINAPI *CreateEnv)(const void *,DWORD,DWORD,HANDLE *);
typedef void (WINAPI *CloseEnv)(HANDLE);

static int send_all(SOCKET sock,const char *buf) {
    size_t n=strlen(buf);
    while(n) {int part=send(sock,buf,(int)n,0); if(part<=0)return 0; buf+=part; n-=(size_t)part;}
    return 1;
}

static int read_until(SOCKET sock,char *buf,size_t size,const char *marker) {
    size_t used=0;
    while(used+1<size) {
        int n=recv(sock,buf+used,(int)(size-used-1),0);
        if(n<=0)return 0;
        used+=(size_t)n; buf[used]=0;
        if(strstr(buf,marker))return 1;
    }
    return 0;
}

static int exchange(int server,const char *nonce) {
    WSADATA ws;
    int r=WSAStartup(MAKEWORD(2,2),&ws); if(r)return r;
    SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if(s==INVALID_SOCKET)return WSAGetLastError();
    struct sockaddr_in a={0}; a.sin_family=AF_INET;
    a.sin_port=htons(PORT); a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    char request[512],response[512],buf[2048]={0};
    snprintf(request,sizeof(request),"GET http://pr56.invalid/%s HTTP/1.1\r\nHost: pr56.invalid\r\nConnection: close\r\n\r\n",nonce);
    snprintf(response,sizeof(response),"HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n%s",nonce);
    if(server) {
        BOOL excl=TRUE;
        if(setsockopt(s,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,(const char*)&excl,sizeof(excl))!=0 ||
           bind(s,(struct sockaddr*)&a,sizeof(a))!=0 || listen(s,1)!=0)return WSAGetLastError();
        SOCKET client=accept(s,NULL,NULL); if(client==INVALID_SOCKET)return WSAGetLastError();
        closesocket(s); s=client;
    } else if(connect(s,(struct sockaddr*)&a,sizeof(a))!=0)return WSAGetLastError();
    DWORD timeout=4500;
    if(setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,(char*)&timeout,sizeof(timeout)) ||
       setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,(char*)&timeout,sizeof(timeout)))return WSAGetLastError();
    if(server) {
        if(!read_until(s,buf,sizeof(buf),"\r\n\r\n") || strcmp(buf,request)!=0)return 40;
        if(!send_all(s,response))return 41;
    } else {
        if(!send_all(s,request))return 42;
        if(!read_until(s,buf,sizeof(buf),nonce) || strcmp(buf,response)!=0)return 43;
    }
    shutdown(s,SD_SEND); closesocket(s); WSACleanup(); return 0;
}

static BOOL has_identity(HANDLE process,PSID expected,BOOL same) {
    HANDLE tok=NULL; if(!OpenProcessToken(process,TOKEN_QUERY,&tok))return FALSE;
    DWORD n=0; GetTokenInformation(tok,TokenAppContainerSid,NULL,0,&n);
    TOKEN_APPCONTAINER_INFORMATION *info=n?malloc(n):NULL;
    BOOL ok=info && GetTokenInformation(tok,TokenAppContainerSid,info,n,&n) &&
        info->TokenAppContainer && (EqualSid(info->TokenAppContainer,expected)!=0)==(same!=0);
    free(info); CloseHandle(tok); return ok;
}


/* Read-only projection of INET_FIREWALL_APP_CONTAINER from the Windows SDK. */
struct cap_list { DWORD count; SID_AND_ATTRIBUTES *items; };
struct binary_list { DWORD count; LPWSTR *items; };
struct network_package {
    PSID package,user;
    LPWSTR name,display,description;
    struct cap_list capabilities;
    struct binary_list binaries;
    LPWSTR directory,full_name;
};
typedef DWORD (WINAPI *enum_packages)(DWORD,DWORD *,struct network_package **);
typedef DWORD (WINAPI *free_packages)(const struct network_package *);

static void *token_field(HANDLE token,TOKEN_INFORMATION_CLASS field) {
    DWORD needed=0;
    GetTokenInformation(token,field,NULL,0,&needed);
    if(!needed || needed>1024*1024)return NULL;
    void *data=malloc(needed);
    if(data && GetTokenInformation(token,field,data,needed,&needed))return data;
    free(data);return NULL;
}

static void observe(HANDLE process,const char *role) {
    HANDLE tok=NULL,host_tok=NULL;
    TOKEN_USER *user=NULL,*host=NULL; TOKEN_APPCONTAINER_INFORMATION *pkg=NULL;
    TOKEN_GROUPS *restricting=NULL;
    PSID peer=NULL; HMODULE module=NULL; struct network_package *entries=NULL;
    if(!OpenProcessToken(process,TOKEN_QUERY,&tok) || !OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&host_tok)) {
        printf("role=%s token_query_error=%lu\n",role,GetLastError());goto done;
    }
    user=token_field(tok,TokenUser);host=token_field(host_tok,TokenUser);
    pkg=token_field(tok,TokenAppContainerSid);restricting=token_field(tok,TokenRestrictedSids);
    if(!user || !host || !pkg || !pkg->TokenAppContainer || !restricting ||
        FAILED(DeriveAppContainerSidFromAppContainerName(profile,&peer))) {
        printf("role=%s token_fields_incomplete\n",role);goto done;
    }
    printf("role=%s user_matches_host=%d package_matches_named_peer=%d restricting_sid_count=%lu\n",
        role,EqualSid(user->User.Sid,host->User.Sid)!=0,EqualSid(pkg->TokenAppContainer,peer)!=0,restricting->GroupCount);
    module=LoadLibraryExW(L"api-ms-win-net-isolation-l1-1-0.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!module){printf("role=%s registry_module_error=%lu\n",role,GetLastError());goto done;}
    enum_packages enumerate=(enum_packages)(void*)GetProcAddress(module,"NetworkIsolationEnumAppContainers");
    free_packages release=(free_packages)(void*)GetProcAddress(module,"NetworkIsolationFreeAppContainers");
    if(!enumerate || !release){printf("role=%s registry_api_unavailable\n",role);goto done;}
    DWORD n=0,rc=enumerate(0,&n,&entries);
    DWORD named=0,owned=0,host_owned=0,missing_user=0,client_owned=0;
    if(rc==0 && (!n || entries)){
        for(DWORD i=0;i<n;i++){
            struct network_package *e=&entries[i];
            if(!e->package) continue;
            if(EqualSid(e->package,peer)){
                named++;
                if(!e->user){missing_user++;continue;}
                owned+=EqualSid(e->user,user->User.Sid)!=0;
                host_owned+=EqualSid(e->user,host->User.Sid)!=0;
            }
            if(e->user && EqualSid(e->package,pkg->TokenAppContainer) && EqualSid(e->user,user->User.Sid))client_owned++;
        }
        printf("role=%s named_peer_rows=%lu for_process_user=%lu for_host_user=%lu missing_user=%lu own_package_user_rows=%lu\n",
            role,named,owned,host_owned,missing_user,client_owned);
    }else printf("role=%s registry_query_error=%lu\n",role,rc);
    if(entries)release(entries);
done:
    if(module)FreeLibrary(module);
    if(peer)FreeSid(peer);
    free(user);free(host);free(pkg);free(restricting);
    if(tok)CloseHandle(tok);
    if(host_tok)CloseHandle(host_tok);
}

static HANDLE start(const wchar_t *mode,const wchar_t *nonce,DWORD_PTR attribute,void *value,
                    SIZE_T length,PSID peer,BOOL server,HANDLE job,DWORD *pid) {
    SIZE_T bytes=0; InitializeProcThreadAttributeList(NULL,1,0,&bytes);
    STARTUPINFOEXW si={0}; si.StartupInfo.cb=sizeof(si);
    si.lpAttributeList=malloc(bytes);
    if(!si.lpAttributeList || !InitializeProcThreadAttributeList(si.lpAttributeList,1,0,&bytes))return NULL;
    wchar_t cmd[512]; swprintf(cmd,512,L"\"%ls\" %ls %ls %u",exe,mode,nonce,(unsigned)PORT);
    PROCESS_INFORMATION pi={0};
    BOOL ok=UpdateProcThreadAttribute(si.lpAttributeList,0,attribute,value,length,NULL,NULL) &&
        CreateProcessW(exe,cmd,NULL,NULL,FALSE,EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED|CREATE_NO_WINDOW,
                       NULL,workdir,&si.StartupInfo,&pi);
    DWORD error=ok?0:GetLastError();
    DeleteProcThreadAttributeList(si.lpAttributeList); free(si.lpAttributeList);
    if(!ok){printf("%ls_start_error=%lu\n",mode,error);return NULL;}
    observe(pi.hProcess,server?"peer":"reference");
    BOOL identity=has_identity(pi.hProcess,peer,server);
    printf("%ls_identity_matches=%d pid=%lu\n",mode,identity,pi.dwProcessId);
    BOOL assigned=FALSE;
    DWORD resumed=(DWORD)-1;
    if(identity) {
        assigned=AssignProcessToJobObject(job,pi.hProcess);
        DWORD assign_error=assigned?ERROR_SUCCESS:GetLastError();
        printf("%ls_job_assigned=%d win32=%lu\n",mode,assigned,assign_error);
        if(assigned) {
            resumed=ResumeThread(pi.hThread);
            DWORD resume_error=resumed==(DWORD)-1?GetLastError():ERROR_SUCCESS;
            printf("%ls_resume_previous_count=%lu win32=%lu\n",mode,resumed,resume_error);
        }
    }
    if(!identity || !assigned || resumed!=1) {
        TerminateProcess(pi.hProcess,220);
        WaitForSingleObject(pi.hProcess,3000);CloseHandle(pi.hProcess);pi.hProcess=NULL;
    }
    *pid=pi.dwProcessId;CloseHandle(pi.hThread);return pi.hProcess;
}

static int listening(DWORD pid) {
    DWORD bytes=0;
    GetExtendedTcpTable(NULL,&bytes,FALSE,AF_INET,TCP_TABLE_OWNER_PID_LISTENER,0);
    MIB_TCPTABLE_OWNER_PID *table=bytes?malloc(bytes):NULL; int found=0;
    if(table && GetExtendedTcpTable(table,&bytes,FALSE,AF_INET,TCP_TABLE_OWNER_PID_LISTENER,0)==NO_ERROR) {
        for(DWORD i=0;i<table->dwNumEntries;i++) {
            MIB_TCPROW_OWNER_PID *row=&table->table[i];
            if(row->dwOwningPid==pid && row->dwLocalAddr==htonl(INADDR_LOOPBACK) &&
                ntohs((u_short)row->dwLocalPort)==PORT){found=1;break;}
        }
    }
    free(table);return found;
}

static DWORD finish(HANDLE p,DWORD ms,const char *name) {
    DWORD state=WaitForSingleObject(p,ms),code=0;
    if(state!=WAIT_OBJECT_0) {TerminateProcess(p,221);WaitForSingleObject(p,3000);}
    if(!GetExitCodeProcess(p,&code))code=222;
    printf("%s_wait=%lu exit=%lu\n",name,state,code);CloseHandle(p);return code;
}

static int run(const wchar_t *nonce,PSID peer) {
    HANDLE server_job=CreateJobObjectW(NULL,NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!server_job || !SetInformationJobObject(server_job,JobObjectExtendedLimitInformation,&limits,sizeof(limits))) return 53;
    BYTE capbuf[SECURITY_MAX_SID_SIZE]; DWORD caplen=sizeof(capbuf);
    if(!CreateWellKnownSid(WinCapabilityPrivateNetworkClientServerSid,NULL,capbuf,&caplen))return 54;
    SID_AND_ATTRIBUTES cap={capbuf,SE_GROUP_ENABLED};
    SECURITY_CAPABILITIES caps={peer,&cap,1,0}; DWORD pid=0;
    HANDLE server=start(L"serve",nonce,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),peer,TRUE,server_job,&pid);
    if(!server)return 55;
    int ready=0;for(int i=0;i<80;i++){if((ready=listening(pid)))break;if(WaitForSingleObject(server,100)==WAIT_OBJECT_0)break;}
    printf("named_peer_listening=%d\n",ready); fflush(stdout);
    DWORD sc=finish(server,ready?45000:0,"peer"); CloseHandle(server_job);
    return ready && sc==0 ? 0 : 59;
}


/* The reference launches only the fixed fetch fixture with the original named-peer policy.
 * The listener and active Cageforge setup are shared with the preceding run. */
static int reference_client(const wchar_t *nonce, PSID peer) {
    unsigned char spec[sizeof(peer_spec)];
    memcpy(spec, peer_spec, sizeof(spec));
    const char url[]="http://127.0.0.1:38191";
    size_t matches=0;
    char port[6];
    if(snprintf(port,sizeof(port),"%u",(unsigned)PORT)!=5)return 71;
    for(size_t i=0;i+sizeof(url)<=sizeof(spec);++i) {
        if(memcmp(spec+i,url,sizeof(url))==0) {
            memcpy(spec+i+sizeof(url)-6,port,5);
            ++matches;
        }
    }
    if(matches!=1)return 72;
    HMODULE module=LoadLibraryExW(L"processmodel.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!module)return 73;
    CreateEnv create=(CreateEnv)(void*)GetProcAddress(module,"CreateProcessSecurityEnvironment");
    CloseEnv close=(CloseEnv)(void*)GetProcAddress(module,"CloseProcessSecurityEnvironment");
    if(!create || !close){FreeLibrary(module);return 74;}
    HANDLE job=CreateJobObjectW(NULL,NULL),env=NULL;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    int result=75;
    if(job && SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits))) {
        HRESULT hr=create(spec,sizeof(spec),0,&env);
        printf("reference_psec_hresult=0x%08lx\n",(unsigned long)hr);
        if(SUCCEEDED(hr) && env && env!=INVALID_HANDLE_VALUE) {
            DWORD pid=0;
            HANDLE client=start(L"fetch",nonce,0x00020023,&env,sizeof(env),peer,FALSE,job,&pid);
            if(client)result=(int)finish(client,18000,"reference");
            close(env);
        }
    }
    if(job)CloseHandle(job);
    FreeLibrary(module);
    return result;
}

int wmain(int argc,wchar_t **argv) {
    if(argc<2)return 61;
    if(argc==3 && !wcscmp(argv[1],L"observe")) {
        wchar_t *end=NULL; DWORD pid=wcstoul(argv[2],&end,10);
        if(!pid || !end || *end)return 70;
        HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
        if(!process){printf("confined open_error=%lu\n",GetLastError());return 71;}
        wchar_t image[32768]; DWORD n=sizeof(image)/sizeof(*image);
        if(!QueryFullProcessImageNameW(process,0,image,&n) || !wcsrchr(image,L'\\') || _wcsicmp(wcsrchr(image,L'\\')+1,L"gateway-probe.exe")) {
            CloseHandle(process);return 72;
        }
        observe(process,"confined");CloseHandle(process);return 0;
    }
    if(argc==2 && !wcscmp(argv[1],L"sid")) {
        PSID peer=NULL; LPWSTR text=NULL;
        if(FAILED(DeriveAppContainerSidFromAppContainerName(profile,&peer)))return 69;
        if(!ConvertSidToStringSidW(peer,&text)){FreeSid(peer);return 70;}
        printf("%ls\n",text);LocalFree(text);FreeSid(peer);return 0;
    }
    return 61;
}
