param location string
param tags object
param vmSize string

@secure()
param adminPassword string

@description('The built-in administrator; on dc01 it becomes the domain administrator. join.ps1 uses this name too.')
param adminUsername string = 'gwimadmin'

// Server Core with the 30 GB disk: the smallest and quickest to boot.
var windowsImage = {
  publisher: 'MicrosoftWindowsServer'
  offer: 'WindowsServer2022'
  sku: '2022-datacenter-core-smalldisk-g2'
  version: 'latest'
}
// brw01 runs Edge, which needs the Desktop Experience. Windows Server 2022
// comes with Edge; a Windows 11 image would need client licences.
var windowsDesktopImage = {
  publisher: 'MicrosoftWindowsServer'
  offer: 'WindowsServer2022'
  sku: '2022-datacenter-smalldisk-g2'
  version: 'latest'
}
var linuxImage = {
  publisher: 'Canonical'
  offer: 'ubuntu-24_04-lts'
  sku: 'server'
  version: 'latest'
}

// The addresses of dc01 and web01 are also set in gwim-it.ps1, which passes
// them to the VM scripts.
var machines = [
  { name: 'dc01', ip: '10.10.0.4', windows: true, desktop: false }
  { name: 'web01', ip: '10.10.0.5', windows: true, desktop: false }
  { name: 'cli01', ip: '10.10.0.6', windows: true, desktop: false }
  { name: 'lnx01', ip: '10.10.0.7', windows: false, desktop: false }
  { name: 'brw01', ip: '10.10.0.8', windows: true, desktop: true }
]

// The VMs have no public addresses and accept nothing from the internet. The
// NAT gateway gives them outbound access only: new virtual networks have none
// by default.
resource natIp 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'nat-ip'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource nat 'Microsoft.Network/natGateways@2024-05-01' = {
  name: 'nat'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: {
    publicIpAddresses: [{ id: natIp.id }]
  }
}

// Azure DNS stays the default so all the VMs can boot at once, before the
// domain exists. join.ps1 points the domain members at dc01.
resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['10.10.0.0/24'] }
    subnets: [
      {
        name: 'lab'
        properties: {
          addressPrefix: '10.10.0.0/24'
          natGateway: { id: nat.id }
          defaultOutboundAccess: false
        }
      }
    ]
  }
}

resource nics 'Microsoft.Network/networkInterfaces@2024-05-01' = [
  for m in machines: {
    name: '${m.name}-nic'
    location: location
    tags: tags
    properties: {
      ipConfigurations: [
        {
          name: 'ip'
          properties: {
            subnet: { id: vnet.properties.subnets[0].id }
            privateIPAllocationMethod: 'Static'
            privateIPAddress: m.ip
          }
        }
      ]
    }
  }
]

resource vms 'Microsoft.Compute/virtualMachines@2024-07-01' = [
  for (m, i) in machines: {
    name: m.name
    location: location
    tags: tags
    properties: {
      hardwareProfile: { vmSize: vmSize }
      storageProfile: {
        imageReference: !m.windows ? linuxImage : m.desktop ? windowsDesktopImage : windowsImage
        osDisk: {
          name: '${m.name}-os'
          createOption: 'FromImage'
          deleteOption: 'Delete'
          managedDisk: { storageAccountType: 'StandardSSD_LRS' }
        }
      }
      osProfile: {
        computerName: m.name
        adminUsername: adminUsername
        adminPassword: adminPassword
        windowsConfiguration: m.windows
          ? {
              provisionVMAgent: true
              // Nothing may reboot or slow the VMs during a run.
              enableAutomaticUpdates: false
              patchSettings: { patchMode: 'Manual' }
            }
          : null
        linuxConfiguration: m.windows ? null : { disablePasswordAuthentication: false }
        customData: m.windows ? null : loadFileAsBase64('../scripts/cloud-init.yaml')
      }
      networkProfile: {
        networkInterfaces: [{ id: nics[i].id, properties: { deleteOption: 'Delete' } }]
      }
    }
  }
]

// Carries test binaries in and logs out, through a short-lived SAS.
resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'gwimit${uniqueString(resourceGroup().id)}'
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }

  resource blobs 'blobServices' = {
    name: 'default'

    resource container 'containers' = {
      name: 'lab'
    }
  }
}

output storageAccountName string = storage.name
