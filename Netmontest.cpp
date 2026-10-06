// netmon.cpp
// Prints every new TCP connection on this machine, using Event Tracing for Windows (ETW).
//
// Build (Developer Command Prompt):  cl /EHsc netmon.cpp
// Run as Administrator (ETW sessions require it).

#include <winsock2.h>   // Must come BEFORE windows.h, or you get redefinition errors.
#include <ws2tcpip.h>   // inet_ntop(): raw address bytes -> "192.168.1.5"
#include <windows.h>
#include <evntrace.h>   // StartTrace, ControlTrace, OpenTrace, ProcessTrace
#include <evntcons.h>   // EVENT_RECORD
#include <atomic>
#include <cstddef>      // offsetof
#include <cstring>      // memcpy
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>

#pragma comment(lib, "advapi32.lib")   // tells the linker where the ETW functions live
#pragma comment(lib, "ws2_32.lib")     // ...and the socket helpers

// ---------------------------------------------------------------------------
// Settings you can play with
// ---------------------------------------------------------------------------

// Identifies the "Microsoft-Windows-Kernel-Network" provider: the part of Windows
// that reports network activity. A GUID is just a 128-bit ID.
const GUID kNetworkProvider =
{ 0x7dd42a49, 0x5329, 0x4832, { 0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88 } };

// Every ETW session needs a unique name. L"..." means wide (16-bit) characters,
// which is what Windows uses internally for text.
const wchar_t* const kSessionName = L"NetConnMonitorSession";

// Set to true to also print the ID, size and raw bytes of events we don't decode.
// This is how you discover what the provider sends. Start here when experimenting.
const bool kShowOtherEvents = false;

// ---------------------------------------------------------------------------
// ByteReader: safely walks through a block of raw bytes
// ---------------------------------------------------------------------------
// An ETW event arrives as a blob of bytes: [PID][size][dest addr][src addr]...
// Instead of pointer arithmetic scattered everywhere, this class wraps it up.
// Every read checks there are enough bytes left, so a short or malformed event
// can't make us read past the end of the buffer.
class ByteReader
{
public:
    ByteReader(const void* data, size_t size)
        : cursor_(static_cast<const BYTE*>(data)),   // BYTE is just unsigned char
        end_(cursor_ + size)                       // one past the last valid byte
    {
    }

    // Copies the next sizeof(T) bytes into 'value' and moves forward.
    // 'T& value' is a reference: the caller's variable is modified directly,
    // no pointer syntax needed. Returns false if there aren't enough bytes left.
    template <typename T>
    bool Read(T& value)
    {
        if (Remaining() < sizeof(T)) return false;
        std::memcpy(&value, cursor_, sizeof(T));   // memcpy avoids alignment problems
        cursor_ += sizeof(T);
        return true;
    }

    // Moves forward without reading (for fields we don't care about).
    bool Skip(size_t count)
    {
        if (Remaining() < count) return false;
        cursor_ += count;
        return true;
    }

    // Hands back a pointer to the next 'count' bytes (without copying) and moves on.
    // 'const BYTE*& out' is a reference to a pointer: we change where the caller's
    // pointer points.
    bool Take(size_t count, const BYTE*& out)
    {
        if (Remaining() < count) return false;
        out = cursor_;
        cursor_ += count;
        return true;
    }

private:
    size_t Remaining() const { return static_cast<size_t>(end_ - cursor_); }

    const BYTE* cursor_;   // next byte to read
    const BYTE* end_;      // one past the last byte
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

// Turns 4 bytes (IPv4) or 16 bytes (IPv6) into readable text.
std::string AddressToString(const BYTE* bytes, bool ipv6)
{
    char text[INET6_ADDRSTRLEN] = {};   // big enough for the longest IPv6 string
    inet_ntop(ipv6 ? AF_INET6 : AF_INET, bytes, text, sizeof(text));
    return text;                        // char array -> std::string
}

// Looks up the program name (like "chrome.exe") for a process ID.
// Returns "?" if Windows won't let us look (system and protected processes).
std::string ProcessName(DWORD pid)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return "?";

    char path[MAX_PATH];
    DWORD length = MAX_PATH;            // in: buffer size, out: characters written
    std::string name = "?";

    if (QueryFullProcessImageNameA(process, 0, path, &length))
    {
        std::string fullPath(path, length);                 // "C:\...\chrome.exe"
     //   size_t slash = fullPath.find_last_of('\\');         // keep only what's after the last '\'
        name = fullPath;
    }

    CloseHandle(process);               // handles must always be closed
    return name;
}

// ---------------------------------------------------------------------------
// Decoding one event
// ---------------------------------------------------------------------------

struct Connection
{
    const char* kind = "";              // "CONNECT" (we dialed out) or "ACCEPT" (someone dialed us)
    DWORD pid = 0;                      // process that owns the connection
    std::string source;
    USHORT sourcePort = 0;
    std::string destination;
    USHORT destinationPort = 0;
};

// Tries to turn a raw ETW event into a Connection.
// Returns false if it's an event type we don't care about or it's malformed.
// 'const EVENT_RECORD&' = read-only reference (no copy, can't modify).
// 'Connection& out'     = reference we fill in for the caller.
bool DecodeConnectionEvent(const EVENT_RECORD& record, Connection& out)
{
    // Each kind of event has an ID. These come from the provider's manifest
    // (see: wevtutil gp Microsoft-Windows-Kernel-Network /ge /gv).
    bool ipv6 = false;
    switch (record.EventHeader.EventDescriptor.Id)
    {
    case 12: out.kind = "CONNECT";              break;   // TCP connect, IPv4
    case 15: out.kind = "ACCEPT";               break;   // TCP accept,  IPv4
    case 28: out.kind = "CONNECT"; ipv6 = true; break;   // TCP connect, IPv6
    case 31: out.kind = "ACCEPT";  ipv6 = true; break;   // TCP accept,  IPv6
    default: return false;                               // some other event: ignore
    }

    // Payload layout: PID(4) size(4) destAddr srcAddr destPort(2) srcPort(2) ...
    // Address fields are 4 bytes for IPv4, 16 for IPv6.
    const size_t addressSize = ipv6 ? 16 : 4;

    ByteReader reader(record.UserData, record.UserDataLength);

    DWORD pid = 0;
    USHORT destinationPort = 0, sourcePort = 0;
    const BYTE* destinationAddress = nullptr;
    const BYTE* sourceAddress = nullptr;

    // && stops at the first failure, so if any read runs out of bytes we bail out.
    bool ok = reader.Read(pid)
        && reader.Skip(4)                                   // 'size' field, unused
        && reader.Take(addressSize, destinationAddress)
        && reader.Take(addressSize, sourceAddress)
        && reader.Read(destinationPort)
        && reader.Read(sourcePort);
    if (!ok) return false;

    out.pid = pid;
    out.source = AddressToString(sourceAddress, ipv6);
    out.destination = AddressToString(destinationAddress, ipv6);
    out.sourcePort = ntohs(sourcePort);          // ports arrive in "network byte order";
    out.destinationPort = ntohs(destinationPort);     // ntohs flips them to normal numbers
    return true;
}

// For exploring: prints an event's ID, size, and every byte in hex.
void PrintRawEvent(const EVENT_RECORD& record)
{
    const BYTE* bytes = static_cast<const BYTE*>(record.UserData);

    std::cout << "event id " << record.EventHeader.EventDescriptor.Id
        << "  payload bytes " << record.UserDataLength << "\n  ";

    // A classic indexed loop, walking the payload byte by byte.
    std::cout << std::hex << std::setfill('0');
    for (USHORT i = 0; i < record.UserDataLength; ++i)
    {
        std::cout << std::setw(2) << static_cast<int>(bytes[i]) << ' ';
    }
    std::cout << std::dec << std::setfill(' ') << '\n';
}

// ---------------------------------------------------------------------------
// The callback: Windows calls this once for every event
// ---------------------------------------------------------------------------
// You never call this yourself; you give Windows a pointer to it, and it calls you.
// It must be a plain function (not a class member) and marked WINAPI.
// While we're inside ProcessTrace on the main thread, Windows calls this on that same
// thread, one event at a time, so we don't need locks.
void WINAPI OnEvent(PEVENT_RECORD record)    // PEVENT_RECORD is just EVENT_RECORD*
{
    Connection connection;
    if (!DecodeConnectionEvent(*record, connection))    // *record: pointer -> reference
    {
        if (kShowOtherEvents) PrintRawEvent(*record);
        return;
    }

    std::cout << connection.kind
        << "  PID " << connection.pid << " (" << ProcessName(connection.pid) << ")  "
        << connection.source << ":" << connection.sourcePort
        << " -> "
        << connection.destination << ":" << connection.destinationPort << '\n';
}

// ---------------------------------------------------------------------------
// NetworkTraceSession: owns the ETW session (RAII)
// ---------------------------------------------------------------------------
// RAII = "resource acquisition is initialization". The constructor starts the
// session; the destructor stops it. Because destructors run automatically, the
// session is cleaned up even if an exception is thrown or you return early.

// Windows wants the settings struct and the session name in ONE contiguous block
// of memory, name right after the settings. This struct guarantees that layout.
struct PropertiesBlock
{
    EVENT_TRACE_PROPERTIES props;
    wchar_t name[64];
};

PropertiesBlock MakeProperties()
{
    PropertiesBlock block = {};                                  // = {} zeroes every byte
    block.props.Wnode.BufferSize = sizeof(block);              // total size of the block
    block.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;     // required flag
    block.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE; // deliver live, no log file
    block.props.LoggerNameOffset = static_cast<ULONG>(offsetof(PropertiesBlock, name));
    return block;
}

class NetworkTraceSession
{
public:
    // Starts the session and subscribes it to the network provider.
    // Throws std::runtime_error on failure (caught in main).
    explicit NetworkTraceSession(const std::wstring& name)
        : name_(name)
    {
        PropertiesBlock block = MakeProperties();
        ULONG result = StartTraceW(&handle_, name_.c_str(), &block.props);

        // A previous run that crashed can leave its session behind. Stop it and retry.
        if (result == ERROR_ALREADY_EXISTS)
        {
            PropertiesBlock stale = MakeProperties();
            ControlTraceW(0, name_.c_str(), &stale.props, EVENT_TRACE_CONTROL_STOP);

            block = MakeProperties();
            result = StartTraceW(&handle_, name_.c_str(), &block.props);
        }

        if (result != ERROR_SUCCESS)
        {
            throw std::runtime_error(
                "StartTrace failed, error " + std::to_string(result) +
                (result == ERROR_ACCESS_DENIED ? " (run as Administrator)" : ""));
        }

        // Subscribe the session to the network provider.
        result = EnableTraceEx2(handle_, &kNetworkProvider,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION, 0, 0, 0, nullptr);
        if (result != ERROR_SUCCESS)
        {
            Stop();   // destructors don't run for a half-built object, so clean up by hand
            throw std::runtime_error("EnableTraceEx2 failed, error " + std::to_string(result));
        }
    }

    ~NetworkTraceSession() { Stop(); }

    // A session is a unique system resource, so copying one makes no sense.
    NetworkTraceSession(const NetworkTraceSession&) = delete;
    NetworkTraceSession& operator=(const NetworkTraceSession&) = delete;

    // Blocks, calling onEvent for every event, until Stop() is called.
    // Windows runs the "loop" for us inside ProcessTrace.
    void Run(PEVENT_RECORD_CALLBACK onEvent)
    {
        EVENT_TRACE_LOGFILEW logfile = {};
        logfile.LoggerName = &name_[0];   // which session to listen to
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.EventRecordCallback = onEvent;     // "call THIS function per event"

        TRACEHANDLE consumer = OpenTraceW(&logfile);
        if (consumer == INVALID_PROCESSTRACE_HANDLE)
        {
            throw std::runtime_error("OpenTrace failed, error " + std::to_string(GetLastError()));
        }

        ProcessTrace(&consumer, 1, nullptr, nullptr);   // returns after the session stops
        CloseTrace(consumer);
    }

    // Safe to call from another thread and safe to call more than once.
    // Stopping the session is what makes ProcessTrace (in Run) return.
    void Stop()
    {
        if (stopped_.exchange(true)) return;   // atomic: only the first call proceeds

        PropertiesBlock block = MakeProperties();
        ControlTraceW(handle_, name_.c_str(), &block.props, EVENT_TRACE_CONTROL_STOP);
    }

private:
    std::wstring name_;                  // session name (wide string)
    TRACEHANDLE handle_ = 0;             // session ID from StartTrace (just a 64-bit number)
    std::atomic<bool> stopped_{ false }; // atomic = safe to touch from several threads
};

// ---------------------------------------------------------------------------
// Ctrl+C handling
// ---------------------------------------------------------------------------
// Windows runs this handler on a separate thread when you press Ctrl+C. All it does
// is stop the session, which lets Run() return on the main thread so the program
// ends normally. No polling loop or extra worker thread needed.
NetworkTraceSession* g_session = nullptr;

BOOL WINAPI OnCtrlC(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT)
    {
        if (g_session) g_session->Stop();
        return TRUE;    // TRUE = "handled, don't kill the process yet"
    }
    return FALSE;
}

// Winsock must be initialized before using its functions and cleaned up afterward.
// Another tiny RAII class: constructor = init, destructor = cleanup.
struct WinsockScope
{
    WinsockScope() { WSADATA data; WSAStartup(MAKEWORD(2, 2), &data); }
    ~WinsockScope() { WSACleanup(); }
};

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
int main()
{
    WinsockScope winsock;

    try
    {
        NetworkTraceSession session(kSessionName);
        g_session = &session;
        SetConsoleCtrlHandler(OnCtrlC, TRUE);

        std::cout << "Monitoring TCP connections. Press Ctrl+C to stop.\n";
        session.Run(OnEvent);          // blocks here until Ctrl+C

        g_session = nullptr;
        std::cout << "Stopped.\n";
    }
    catch (const std::exception& error)
    {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}