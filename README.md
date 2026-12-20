# Lanrith router configuration

Use this template to build a router from your own `config.yaml`. A pull request checks the configuration. Merging an image change to `main` publishes a signed installer and update in your repository’s Releases. You choose when to install them.

## Set up an owner repository

1. Choose **Use this template**, create the repository, clone it and create a bootstrap branch. A public repository exposes the committed network configuration, public certificates and release metadata.
2. Install Git, GitHub CLI, OpenSSL, Python 3 and PyYAML. Install PyNaCl (`python3-nacl` on Debian) to import signing keys, certificates and service credential files. Authenticate `gh` as an administrator of the new repository.
3. Run the guided setup below. For an existing router, have your owner YAML, enrolled boot certificate and corresponding private key available locally. For a new router, setup asks for the WAN and LAN selectors, LAN subnet, DHCP range and an administrator SSH public key.
4. Review the config, public certificates, locks and workflow diff. Open a PR and merge when **Configuration checks** passes. Review subsequent builds under **Actions → Build router**.

```sh
python3 scripts/setup.py OWNER/REPO --guided --signing-profile solo
```

Setup keeps the permanent machine ID and existing authorities on reruns. Newly generated private keys go in the private backup directory you select outside the checkout. Store an independent offline backup. A fresh device and release stream can use a new identity. Preserve the existing identity and a monotonic sequence for an in-place router update.

### Manual setup

Edit `config.yaml`, or replace it with your existing owner config. Set the hostname, MAC selectors, permanent machine ID, admin SSH public key and release image ID. For a fresh copy of the starter, `python3 scripts/initialize.py` replaces its example machine ID. Commit your public boot and evidence certificates under `trust/`. Guided setup creates an RSA-2048 TPM policy authority with exponent 65537 at `trust/pcr.crt`. Existing TPM owners can retain a compatible enrolled boot authority for that role. Boot and evidence each have their own signing authority.

```sh
python3 scripts/update-platform.py
python3 scripts/setup.py OWNER/REPO --signing-profile solo --configure-protections
python3 scripts/setup.py OWNER/REPO --signing-profile solo --import-keys \
  --boot-key /private/boot.key --evidence-key /private/evidence.key \
  --pcr-key /private/pcr.key --recovery-hash-file /private/recovery.hash \
  --release-passphrase-file /private/release.passphrase \
  --service-directory /private/owner-credentials
```

Use the flags for your declared features. Serial login takes `--serial-hash-file`. Keep private input files owned by the calling user with mode `0600`. Public builds require a release passphrase of 16–1024 printable ASCII characters. Setup stores it in both signing and evidence environments. Save it separately from your release downloads. The platform updater verifies the latest immutable, stable release, its attestations and current security assessment. It reports when the required build interface is still awaiting publication.

Install an owner-controlled GitHub App on this repository with **Contents**, **Pull requests** and **Workflows** write access. Import its credentials into the update environment.

```sh
python3 scripts/setup.py OWNER/REPO --signing-profile solo --import-update-credentials \
  --update-app-id APP_ID --update-app-key /private/update-app.key
```

A fine-grained token restricted to this repository with the same permissions also works with `--update-token /private/update.token`. Use one update authority. Keep merge approval with the owner.

## Router settings and service secrets

The configuration holds network intent, hardware observations under `hardware.facts`, retained addresses under `translation.nat64.retained_allocations` and credential references. The lockfiles select releases. Custom extensions can use `extensions.lock` and a reviewed file tree under `extensions/ID/root/`.

```yaml
credentials:
  directory_bind: "${LANRITH_SERVICE_DIRECTORY_BIND}"
  vpn_bgp: "${LANRITH_SERVICE_VPN_BGP}"
```

The directory declaration refers to `credential: directory_bind`. Locally, launch the builder with `LANRITH_SERVICE_DIRECTORY_BIND` set by your secret manager. In Actions, store the same name in `lanrith-signing`. During setup, `--service-directory` reads one private file per active logical reference, such as `/private/owner-credentials/directory_bind`. Validation lists the names without reading their values.

Rotate an individual value with the interactive command below, then dispatch **Build router** on `main`. The assembly step checks the native format of each active credential. Each installed slot keeps the credentials from its own build.

```sh
gh secret set LANRITH_SERVICE_DIRECTORY_BIND --repo OWNER/REPO --env lanrith-signing
```

For a multiline credential, use the file importer to preserve its exact bytes, including a final newline. To rotate one entry, pass `--service-directory /private/owner-credentials --service-reference snmp_user` to the same setup command. The importer encrypts the file with GitHub’s public key before sending it. [GitHub secret encryption](https://docs.github.com/en/rest/guides/encrypting-secrets-for-the-rest-api)

Existing owners can retain private `file:` sources and their hosted `LANRITH_SERVICE_CREDENTIALS` bundle of base64-encoded values. Choose one credential source mode for the active services in a hosted build.

## Authentik VLAN assignment

If your switches use RADIUS MAC admission, set the default network for an unregistered device in `identity.radius.admission.network`. Map exact Authentik group names to your declared networks under `vlan_groups`, for example `vlan-untrusted: untrusted`. An active device with one matching group gets that network's VLAN. [Lanrith configuration reference](https://github.com/Lanrith/lanrith/blob/main/docs/configuration.md#assign-vlans-from-authentik)

## Signing profiles

| Profile | Review and secret scope |
| --- | --- |
| `solo` | Main requires a PR and passing **Configuration checks**. A single owner can merge. Signing, evidence and updates each have their own environment limited to the branch `main`. |
| `protected` | Main also requires an independent approving review. Each environment admits protected branches. This is the default for setup. |
| `repository` | Keys and service secrets live at repository scope. Every writer can change a workflow to read them. This supports owners without environment protection. Omit `--configure-protections`. |

PR checks compile the config using the reviewed platform. If the PR changes the lock, the base branch’s updater verifies the candidate release before the candidate compiler runs. The pinned reusable workflow admits the merged request. The owner workflow runs the matching platform assembly jobs so its named environment secrets resolve in the owning repository. Assembly runs offline. A separate runner verifies both products and signs release evidence. [GitHub Actions secret scopes](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets)

## First boot with factory Secure Boot keys

The starter pins Debian's signed shim in `hardware.boot.removable_shim_sha256`. The target firmware needs to allow the corresponding Microsoft third-party UEFI CA. Keep Secure Boot enabled and select the USB's default UEFI entry. For a first install, follow the [one-time MokManager steps](https://github.com/Lanrith/lanrith/blob/main/docs/recovery.md#first-install-with-factory-keys). Verify the public `LANRITH.CER` on the USB against your independently trusted `trust/boot.crt` before enrollment. Leave the firmware keys and TPM intact.

Imported configurations preserve their existing trust choice. Without the shim pin the firmware must already accept the owner certificate directly. When a platform changes shim, review the new binary and update its SHA-256 pin with the platform change. Changing the bootloader of an existing disk requires separate maintenance.

## Updates and downloads

The daily base check refreshes `automation/lanrith-platform`. If the next release needs a config migration, commit the fix on that PR. A second release updates that branch and preserves your commits. The separate daily template check refreshes `automation/lanrith-template`, using `template.lock` and a three-way merge of managed tools, tests and workflows. When template edits overlap yours, the PR lists the affected files in `template.lock`. Resolve them on the branch and run `python3 scripts/update-template.py --accept-resolutions` to keep the reviewed contents and advance the lock. Both checks also support manual dispatch.

For an owner created before versioned template releases, run the new `scripts/update-template.py --owner /path/to/owner --adopt-from TEMPLATE_COMMIT` from a checkout of the versioned template. Use the original template commit, review the migration and commit the resulting lock. Template maintainers bump `template.lock` through a reviewed PR and dispatch **Release template tools** on main with immutable releases enabled.

An image-affecting merge or manual rebuild publishes `deployment-N`. The sequence is `release.sequence_floor + GITHUB_RUN_NUMBER`. When recreating a repository or workflow for an existing router, raise the floor above the highest issued sequence. A retry verifies an existing release for the same commit and sequence. Release notes include the pinned base and the exact installer and update preparation commands.

For platforms with `local-v1` recovery, the same signed deployment can update several earlier deployments of the same router. You can skip releases and rebuild on one base. Keep the image ID, machine ID, signing keys and PCR authority stable. The router checks the higher sequence, state compatibility, health and its own accepted slot before staging. The workflow needs no previous release download or per-disk fallback secrets.

The installed updater must already support this mode. A router on 0.1.55 needs a separate transition. Check [installation and recovery](https://github.com/Lanrith/lanrith/blob/main/docs/recovery.md) before planning an in-place update. Publishing a release leaves installation and reboot under your control.

Download all assets and verify them against your independently trusted boot certificate. A public deployment includes a bootable installer with its encrypted payload, an encrypted update, signed download index and signed provenance. Decrypted updates and installed roots contain service credentials. Keep the passphrase and offline recovery keys separately. [Lanrith operations](https://github.com/Lanrith/lanrith/blob/main/docs/operations.md) · [Local build and trust](https://github.com/Lanrith/lanrith/blob/main/docs/build-and-trust.md)
