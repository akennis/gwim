// Everything the lab creates lives in one resource group, so deleting that
// group is a complete teardown. Do not add anything outside it.
targetScope = 'subscription'

@description('Resource group to create. Deleting it removes the whole lab.')
param resourceGroupName string

param location string

@description('UTC time after which "gwim-it.ps1 reap" may delete the group.')
param expiresUtc string

@description('Size of all five VMs. gwim-it.ps1 always passes its own -VmSize, whose default matches this one.')
param vmSize string = 'Standard_D2as_v4'

@secure()
param adminPassword string

var tags = {
  purpose: 'gwim-it'
  expires: expiresUtc
}

resource rg 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: resourceGroupName
  location: location
  tags: tags
}

module lab 'lab.bicep' = {
  scope: rg
  params: {
    location: location
    tags: tags
    vmSize: vmSize
    adminPassword: adminPassword
  }
}

output storageAccountName string = lab.outputs.storageAccountName
