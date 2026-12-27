# Reports, as JSON, whether Windows lets Edge send the current user's
# credentials to -Url without asking, and the settings that decide it. Run by
# edge-login.mjs as the user Edge runs as: asked as SYSTEM, Windows puts every
# site in the Internet zone.
#
# Edge, like Chrome, asks the same question here, when no AuthServerAllowlist
# policy is set: the URL's zone, and the zone's policy for the
# URLACTION_CREDENTIALS_USE action. Silent logon allows it anywhere;
# "automatic logon only in the Intranet zone" only in the Intranet zone.
param(
    [Parameter(Mandatory)][string]$Url,
    # The registrable domain, the key Group Policy maps: gwim.test.
    [Parameter(Mandatory)][string]$Domain
)
$ErrorActionPreference = 'Stop'

Add-Type @'
using System;
using System.Runtime.InteropServices;

[ComImport, Guid("79eac9ee-baf9-11ce-8c82-00aa004ba90b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IInternetSecurityManager {
    [PreserveSig] int SetSecuritySite(IntPtr site);
    [PreserveSig] int GetSecuritySite(out IntPtr site);
    [PreserveSig] int MapUrlToZone([MarshalAs(UnmanagedType.LPWStr)] string url, out int zone, int flags);
    [PreserveSig] int GetSecurityId([MarshalAs(UnmanagedType.LPWStr)] string url, IntPtr id, ref int size, IntPtr reserved);
    [PreserveSig] int ProcessUrlAction([MarshalAs(UnmanagedType.LPWStr)] string url, int action, out int policy, int policySize,
        IntPtr context, int contextSize, int flags, int reserved);
}

public static class GwimZones {
    const int URLACTION_CREDENTIALS_USE = 0x1A00;
    const int PUAF_NOUI = 0x1;

    static IInternetSecurityManager Manager() {
        return (IInternetSecurityManager)Activator.CreateInstance(
            Type.GetTypeFromCLSID(new Guid("7b8a2d94-0ac9-11d1-896c-00c04fb6bfc4")));
    }

    public static int Zone(string url) {
        int zone;
        Marshal.ThrowExceptionForHR(Manager().MapUrlToZone(url, out zone, 0));
        return zone;
    }

    public static int CredentialsPolicy(string url) {
        int policy;
        int hr = Manager().ProcessUrlAction(url, URLACTION_CREDENTIALS_USE, out policy, 4, IntPtr.Zero, 0, PUAF_NOUI, 0);
        // S_FALSE means the action is not allowed; the policy is still set.
        if (hr < 0) Marshal.ThrowExceptionForHR(hr);
        return policy;
    }
}
'@

function Get-Value([string]$Key, [string]$Name) {
    $item = Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue
    if ($item) { $item.$Name } else { $null }
}

$zone = [GwimZones]::Zone($Url)
$policy = [GwimZones]::CredentialsPolicy($Url)
# 0x00000 silent logon; 0x20000 automatic logon only in the Intranet zone.
$sends = $policy -eq 0 -or ($policy -eq 0x20000 -and $zone -eq 1)

$ie = 'SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
$zoneMap = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap'
[ordered]@{
    user                    = "$env:USERDOMAIN\$env:USERNAME"
    zone                    = $zone
    credentialsPolicy       = $policy
    edgeSendsCredentials    = $sends
    zoneMapPolicy           = Get-Value "HKLM:\$ie\ZoneMap\Domains\$Domain" '*'
    intranetLogonPolicy     = Get-Value "HKLM:\$ie\Zones\1" '1A00'
    ieHardenMachine         = Get-Value "HKLM:\$zoneMap" 'IEHarden'
    ieHardenUser            = Get-Value "HKCU:\$zoneMap" 'IEHarden'
    # Machine and user policy, joined; empty when neither is set.
    authServerAllowlist     = (@(Get-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'AuthServerAllowlist'
                                 Get-Value 'HKCU:\SOFTWARE\Policies\Microsoft\Edge' 'AuthServerAllowlist') | Where-Object { $_ }) -join ';'
    authSchemes             = (@(Get-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'AuthSchemes'
                                 Get-Value 'HKCU:\SOFTWARE\Policies\Microsoft\Edge' 'AuthSchemes') | Where-Object { $_ }) -join ';'
    # 1 puts the port in the SPN Edge asks a ticket for.
    enableAuthNegotiatePort = Get-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'EnableAuthNegotiatePort'
} | ConvertTo-Json -Compress
