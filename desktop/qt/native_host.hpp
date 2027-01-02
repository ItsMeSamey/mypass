#pragma once
// SPDX-License-Identifier: MIT
// Native messaging entrypoint in the single desktop executable.
namespace mp {
inline constexpr char BrowserExtensionOrigin[]="chrome-extension://oheopgkmpamjmcmembcoineijcmpblhc/";
int nativeHostMain();
int desktopActivationMain();
}
