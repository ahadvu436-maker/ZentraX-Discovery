# Azure read-only discovery permissions

The connector uses Azure Resource Graph and the caller's Azure identity. Grant only the
minimum read permissions required by the customer-approved subscriptions. The common
built-in **Reader** role is broad; for production, define and review a custom role
containing only the required read actions and Resource Graph query access.

The connector requires explicit subscription UUIDs and does not enumerate subscriptions
outside that scope. It does not change resources. Resource Graph visibility is limited
by the caller's RBAC permissions and indexed resource types. Backup-related resource
records are discovery evidence only; they do not prove restore capability.

Local dependency: `azure-identity`, `azure-mgmt-resourcegraph`.
