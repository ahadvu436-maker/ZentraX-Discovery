# Google Cloud read-only discovery permissions

The connector calls Cloud Asset Inventory `searchAllResources` separately for each
explicitly authorized project. Grant the caller `cloudasset.assets.searchAllResources`
at the narrowest suitable project scope (commonly via a custom role). Ensure the Cloud
Asset API is enabled. Additional asset visibility may require service-specific read
permissions and APIs.

The connector does not mutate resources. Results are limited to assets indexed and
visible to the caller. Backup/DR resource types are surfaced only when Cloud Asset
Inventory indexes them and the caller can see them; no restore test is performed.

Local dependency: `google-cloud-asset`. Authentication uses Application Default
Credentials; do not commit service-account keys.
