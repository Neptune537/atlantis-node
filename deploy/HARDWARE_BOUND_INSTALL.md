# Atlantis binary-only node installation

Atlantis is a backend service. Publish compiled Rust/Goose artifacts, signed
release manifests, and hashes to nodes; never ship the source tree, build
cache, signing seed, or developer credentials in an installer image. A binary
can still be inspected or reverse engineered. Hardware binding controls which
device can receive credentials and run privileged services; it cannot make
distributed code uninspectable.

The old `scripts/install.sh` downloads `latest` without verifying a release
signature or digest and has a container fallback. Do not use it for secured
nodes. The Rust `node_release_stage` command verifies a release signature,
owner, node ID, claimed node public key, CPU architecture, expiry, a node-key
proof of possession, and the exact binary SHA-256 before staging the binary.
The release issuer DID must be pinned separately from the manifest. Stage
before activating a service, and retain the previous verified release for
rollback. This command does not set up systemd or claim that the signing key
resides in hardware.

The offline `node_release_sign` binary accepts an owner-only raw 32-byte
issuer seed, owner DID, claimed node ID/public key, architecture, version,
binary, expiry timestamp, and output manifest path. The target runs
`node_release_stage --challenge MANIFEST_JSON` and has its claimed node key
sign those exact bytes. The target then runs `node_release_stage MANIFEST_JSON
BINARY DEVICE_PROOF_HEX TRUSTED_ISSUER_DID OWNER_DID NODE_ID NODE_PUBKEY_HEX
OUTPUT_BINARY`. Keep the issuer seed off the target. The node's private key
must be held by the TPM/secure element provider; a file key proves possession
but does not establish hardware binding.

For actual hardware binding, provision a nonexportable node key in a TPM 2.0
or suitable secure element, then use that key for the existing one-time
`/api/auth/node/claim-challenge` flow and for the install proof. On hosts with
TPM 2.0, seal service credentials to the same device and require them at
runtime. On Raspberry Pi, secure boot and disk encryption protect the boot
chain and stored secrets; verify support on each Pi model before irreversible
OTP provisioning. A host without a hardware root of trust remains a
software-bound node and must not be described as hardware-bound.

The release manifest currently binds a binary to a claimed public key, but
there is no TPM/secure-element attestation or runtime sealed-credential check
in this repository. Add those gates before enabling automatic installation or
claiming device-locked execution. The existing vault fallback to `/etc/machine-id`
is unsuitable as a hardware secret. Protected Home Node startup now uses
`NetworkKeyVault::open_secure`: it requires a credential file supplied through
`CREDENTIALS_DIRECTORY/atlantis-vault-master-key` or
`ATLANTIS_VAULT_MASTER_KEY_FILE`, rejects a wrong key, and refuses plaintext
legacy vaults. Supply at least 32 random bytes with owner-only file permissions.
Where TPM 2.0 is present, seal the credential with systemd credentials and
load it with `LoadCredentialEncrypted=` in the service unit. A file-only
credential on a node without TPM is software-bound.

Before switching an existing node, stop its Atlantis service and back up the
data directory. Run the Rust `atlantis_vault_migrate DATA_DIR NODE_ID` binary
with `ATLANTIS_VAULT_MASTER_KEY_FILE` pointing to the new credential. It
decrypts the previous vault using the old configured secret or machine ID,
keeps a restricted encrypted backup, and writes the new ciphertext atomically.
Verify the new vault opens before restarting. Provision `LORA_MESH_AEAD_KEY` in
the vault (or an explicit `ATLANTIS_LORA_MESH_KEY`) before startup; the compiled
default has been removed. Do this separately for the two Pi nodes and
workstation, using each node's actual ID and credential.

For primary nearby owner verification, enroll the Android device's public key
after account sign-in. The node issues a 120-second random challenge bound to
the owner, node, and action digest. The phone signs it using its protected key
over a local authenticated Bluetooth connection. The verifier must consume the
nonce once. A visible Bluetooth MAC or RSSI is only a proximity hint. The
`BleOwnerApproval` implements signature checks. The Home Node now stores an
enrolled owner key and atomically consumes each challenge once, but these
methods must be called only after account authentication or from a trusted
local Bluetooth adapter. Android Keystore and BlueZ GATT transport are not yet
connected, so Bluetooth is not currently an active login method.
