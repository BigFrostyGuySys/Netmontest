# Netmontest

A C++ console program for Windows that uses Event Tracing for Windows (ETW) to print network connections as they happen.

It gives you a starting point for malware analysis: find the IPs and ports tied to the process IDs (PIDs) you are investigating, then focus on those in Wireshark, which doesn't normally show which process sent a packet.

This is a learning project.

## Analysis workflow

1. In an isolated analysis VM, start a Wireshark capture and run Netmontest as Administrator.
2. Run the sample.
3. Note the PIDs you care about, including any child processes.
4. In Netmontest's output, find the remote IPs and ports for those PIDs.
5. Filter the capture in Wireshark, replacing the example address and port:

```text
ip.addr == 203.0.113.10 && tcp.port == 443
```

Use `udp.port` for UDP and `ipv6.addr` for IPv6.

### Limitations

- Start monitoring before the sample runs, or early connections will be missed.
- Injected code shows up under the host process's PID, so check processes the sample may have touched.
- DNS lookups are often made by the Windows DNS Client service (`svchost.exe`), not the sample's PID. Check DNS traffic in the capture separately.

## Requirements

- Windows
- Visual Studio with the **Desktop development with C++** workload, in a version that can open `.slnx` solutions (Visual Studio 2022 17.14 or later)
- Administrator rights, which ETW network tracing normally needs

## Build

```bash
git clone https://github.com/BigFrostyGuySys/Netmontest.git
```

1. Open `Netmontest.slnx` in Visual Studio.
2. Select a configuration and platform, such as **Release** and **x64**.
3. Choose **Build > Build Solution** (`Ctrl+Shift+B`).

## Run

Open a terminal **as Administrator**, go to the build output folder and run:

```powershell
.\Netmontest.exe
```

For an x64 Release build, the output folder is usually `x64\Release\`.

Press `Ctrl+C` to stop.

## Project layout

| File | Purpose |
| --- | --- |
| `Netmontest.cpp` | Program source |
| `Netmontest.slnx` | Visual Studio solution |
| `Netmontest.vcxproj` | Project and build settings |
| `Netmontest.vcxproj.filters` | Solution Explorer file grouping |

## Troubleshooting

- **Access denied at startup:** run the program from an elevated terminal.
- **Trace session already exists:** an earlier run may not have shut its session down. List active sessions with `logman query -ets`, then stop the leftover one with `logman stop "<session name>" -ets`.

## Responsible use

Run this only on systems you own or are authorized to monitor. Connection data can be sensitive, so handle captured output with care.
