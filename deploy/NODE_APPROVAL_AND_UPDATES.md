# Node contact approval and next-boot updates

The existing owner-initiated node claim route remains available. A new node can
also contact the auth API first with a signed `NodeContactProof` through
`POST /api/node/contact`. The response includes a random 16-hex-character
pairing code, contact ID, and ten-minute expiry. The node must display the
code locally. The signed-in owner enters it on tr7n7t7.com; the site calls
`POST /api/auth/node/contact-approve` with `{"pairing_code":"..."}`. This
atomically binds the proven node key to the account. The node can poll
`GET /api/node/contact/{contact_id}/status` for an approval boolean. The
node can also send a fresh signed proof to `POST /api/node/ownership/status`
to learn whether its key has a verified account claim and, if so, the owner
DID. Reused proof nonces are rejected. The
public contact endpoint needs ingress rate limiting in deployment. The current
site client has not yet been wired to show the approval form.

For updates, the owner reviews a signed `NodeReleaseManifest` and HTTPS binary
URL, then calls `POST /api/auth/nodes/{node_id}/update`. The API checks the
owner's claim, pinned issuer DID (`ATLANTIS_RELEASE_ISSUER_DID`), signature,
target node key, expiry, and release URL origin. The node submits a fresh
signed `NodeContactProof` to `POST /api/node/update/poll`; replayed nonces are
rejected. `node_update_agent fetch` then downloads the assigned binary,
verifies its SHA-256 and signature, and writes `pending-update.json`. It does
not replace the running executable. The `node_update_agent activate` command
rechecks the manifest and digest, moves the current binary to `.previous`,
and activates the candidate. The included systemd unit runs it before
`atlantis.service` at boot when a pending update exists.

The `node_update_agent make-proof` command creates a fresh signed proof from
the node's provisioned 32-byte seed. The fetch timer runs it before each poll,
so a proof file is never reused. The example service loads the seed through
systemd encrypted credentials. Verify that the seed's public key matches the
claimed key, and seal it to TPM2 where supported. A file-only credential is
software bound. Create `/var/lib/atlantis/updates`, install the Rust updater
and both unit files, configure `/etc/atlantis/update-identity.env`, and enable
the timer plus the boot activation unit only after testing a release on that
node. Neither unit nor the site approval UI is deployed by this change. The
artifact source must host the signed release
binary at `https://tr7n7t7.com/releases/` without redirects. The previous
binary is retained for rollback; automatic health-triggered rollback is still
required before enabling unattended activation in production.
