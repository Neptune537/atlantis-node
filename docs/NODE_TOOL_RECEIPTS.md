# Device-bound tool receipts

The Home Node already uses `/api/auth/node/claim-challenge` and
`/api/auth/node/claim-commit` to bind a device public key to an account.
Only a completed claim can receive a tool receipt. An inventory row alone
does not qualify.

Configure the auth API with a dedicated 32-byte Ed25519 seed as
`ATLANTIS_TOOL_RECEIPT_SIGNING_SEED_HEX` (64 hex characters). Keep it in the
Home Node secret store. Configure `ATLANTIS_NODE_TOOL_CATALOG_JSON` as a JSON
array of `ToolArtifact` records with `tool_id`, `version`, `harness_id`,
`download_url`, and `sha256_hex`. URLs must be under
`https://tr7n7t7.com/tools/`. Publish actual tool bytes at the matching URLs;
the receipt API does not upload or host artifacts.

An authenticated owner can request
`GET /api/auth/nodes/{node_id}/tool-receipt`. The response is signed by the
configured Home Node issuer, scoped to that owner and the claimed device key,
and expires after one hour. Transfer the receipt file to that device. On the
device, run `node_tool_sync RECEIPT_JSON OWNER_DID NODE_ID LOCAL_PUBKEY_HEX
TRUSTED_ISSUER_DID STAGING_DIR`. Pin the issuer DID during initial setup,
outside the downloaded receipt. The sync command verifies the receipt, fetches
the HTTPS artifacts without redirects, checks SHA-256, and stages them as data.
It does not execute downloaded files or grant harness capabilities.

Each harness must explicitly load staged artifacts whose `harness_id` matches
its own identity and apply its normal capability policy. Revocation requires
the device to check the current claim/catalog with the Home Node; an already
issued offline receipt remains valid until its one-hour expiry. Automated
node-authenticated receipt delivery and a public `/tools/` release route are
still required for unattended pulls.
