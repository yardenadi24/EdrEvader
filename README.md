# Shhh

A research kernel driver that hooks Windows process-creation notify routines
to selectively suppress events for chosen processes. Built as an offensive
exercise against my own EDR.

## Components

- `ShhhDriver/` — kernel-mode driver. Resolves the notify routine array at
  runtime, installs inline hooks on registered callbacks by owner module,
  filters by target process name.
- `ShhhAgent/` — user-mode CLI that talks to the driver via IOCTL.

## Build

Open `Shhh.sln` in Visual Studio with the WDK installed (10.0.22621 or
newer). Build x64 Debug. Test signing must be enabled on the test machine
and HVCI must be off.

## Usage

    sc create Shhh type= kernel binPath= "C:\path\to\Shhh.sys"
    sc start Shhh

    ShhhAgent.exe hook    testDriver.sys
    ShhhAgent.exe protect target.exe
    ShhhAgent.exe list
    ShhhAgent.exe clear

## Disclaimer

Research code. Will not work against production EDRs with self-protection
or HVCI enabled. Tested only against my own driver in a snapshotted VM.
Provided for educational purposes — Windows internals, driver development,
and reverse engineering.

## Reading

A writeup of the reversing process and design decisions: [TODO]