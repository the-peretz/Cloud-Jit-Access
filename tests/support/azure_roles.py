"""Expected Azure built-in role IDs, independent of the provider allowlist."""

USER_ACCESS_ADMINISTRATOR_ROLE_ID = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
VAULT_VALUE_READER_ROLE_ID = "4633458b-17de-408a-b874-0445c86b69e6"

ROLES = {
    "Reader": "acdd72a7-3385-48ef-bd42-f606fba81ae7",
    "Contributor": "b24988ac-6180-42a0-ab88-20f7382dd24c",
    "Owner": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
    "User Access Administrator": USER_ACCESS_ADMINISTRATOR_ROLE_ID,
    "Storage Blob Data Reader": "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
    "Key Vault Secrets User": VAULT_VALUE_READER_ROLE_ID,
}
