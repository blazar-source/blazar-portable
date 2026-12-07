# Chrome — ordinary user files without a folder list

## User workflow

The Chrome file access setting has two modes:

- **Working folders** (existing/default behavior): transfers are restricted to
  the owner's configured workspaces.
- **Ordinary files on all accessible drives** (explicit owner opt-in):
  specify the local file and destination website in natural language. The
  assistant resolves the exact file and browser input automatically. No
  additional working-folder grant is required for each ordinary file.

The wizard persists `permissions.chrome_file_access` as `workspaces` or
`user_files`. Existing settings without the field retain the previous
behavior. Switching back restores workspace-only transfers without
discarding the existing workspace list. The separate Files & Terminal
module keeps its existing permissions.

The broader mode supports ordinary regular local files with arbitrary
upload extensions, including audio projects and archives. Existing
Windows ACLs, protected system/application/credential paths, other user
profiles, symlink/reparse and handle identity protections remain effective.
Only the explicitly selected file is opened; disk roots are not scanned
and no arbitrary terminal or browser script permission is granted.

The requested site and exact file input still need to match at submission,
but these are internal details, not questions for the owner. No file
content travels through the LLM context. Selection is not proof of final
provider acceptance; check the provider result.

## Current transport limits

This changes file selection policy, not the chunked Native Messaging
transport. Single uploads still require a nonempty file of at most 128 MiB.
The current download transfer retains its extension set and 2 GiB limit.
Large-file upload needs a separate native file-picker/streaming design
rather than simply increasing a browser-memory limit.

## Acceptance

Source tests cover legacy behavior, opt-in and revocation, project/archive
and extensionless uploads, protected locations, no-overwrite download
destination, unchanged terminal permissions, and owner-confirmed wizard
persistence. Existing Chrome transfer, wizard and Files & Terminal suites
were also run. A separate frozen package is required for installed Native
Host activation; do not write the new mode into old host settings until
a compatible build is selected.
